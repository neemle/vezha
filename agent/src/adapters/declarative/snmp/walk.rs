//! Reading a device (VEZHA-208 S4b): scalar GETs and table walks over a [`Session`], with the caps that
//! make a hostile or broken agent cost bounded work.
//!
//! * [`Budget`]: the hard cap on variable bindings a RUN may receive (counted when a response arrives,
//!   before it is used: the cap is on what was read, whatever came of it). Over it the run fails with
//!   the class `limit`.
//! * [`get_scalars`]: GET in chunks that fit a request. A response must answer THE QUESTION: the same
//!   number of bindings with the same names in the same order, else the class `response`. `tooBig`
//!   halves the chunk; a v1-style `noSuchName` drops the named binding and asks the rest again; the three
//!   exceptions (noSuchObject, noSuchInstance, endOfMibView) mean "no value".
//! * [`walk_table`]: GETBULK over the columns of a table, several columns in one request
//!   (RFC 3416 section 4.2.3: the repeaters are interleaved row by row), `max_repetitions` rows a
//!   request, `tooBig` halves it. A column ends at endOfMibView, at the first name that is not under
//!   the column, or at a response with nothing in it. Loops: every name a column returns must be
//!   strictly greater than the one before it (and than the name it was asked from); a column that
//!   goes backwards or stands still is a hostile or broken agent, the walk stops with `walk_loop` and
//!   nothing of the table is used. Rows: at most `max_rows` distinct row indexes per table; the first
//!   index over the cap ends the column and the table is marked truncated (a cap the operator chose,
//!   not an error). A request that returns no progress at all ends the walk too, so every walk ends.

use std::collections::BTreeMap;

use super::message::{RequestKind, Response, Value, ERR_NO_ERROR, ERR_NO_SUCH_NAME, ERR_TOO_BIG};
use super::oid::Oid;
use super::transport::{Session, SnmpError};

/// Columns walked in one GETBULK.
pub const MAX_COLUMNS_PER_REQUEST: usize = 8;
/// Names in one GET.
pub const MAX_GET_CHUNK: usize = 16;

/// The variable bindings a run may still receive.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    left: usize,
    pub used: usize,
    requests: usize,
}

/// The most requests (exchanges, not datagrams) one run sends to a device: a device that answers one
/// binding at a time is not walked a thousand times in a run.
pub const MAX_REQUESTS_PER_RUN: usize = 256;

impl Budget {
    pub fn new(max_varbinds: usize) -> Self {
        Self {
            left: max_varbinds,
            used: 0,
            requests: 0,
        }
    }

    /// A request is about to be sent: `limit` when the run has sent its share.
    pub fn request(&mut self) -> Result<(), SnmpError> {
        if self.requests >= MAX_REQUESTS_PER_RUN {
            return Err(SnmpError("limit"));
        }
        self.requests += 1;
        Ok(())
    }

    /// `n` bindings arrived: `limit` when there are no more to give.
    pub fn take(&mut self, n: usize) -> Result<(), SnmpError> {
        if n > self.left {
            self.used += self.left;
            self.left = 0;
            return Err(SnmpError("limit"));
        }
        self.left -= n;
        self.used += n;
        Ok(())
    }

    #[cfg(test)]
    pub fn left(&self) -> usize {
        self.left
    }
}

fn check_status(response: &Response) -> Result<(), SnmpError> {
    match response.error_status {
        ERR_NO_ERROR => Ok(()),
        ERR_TOO_BIG => Err(SnmpError("too_big")),
        ERR_NO_SUCH_NAME => Err(SnmpError("no_such_name")),
        _ => Err(SnmpError("snmp_error")),
    }
}

/// The values of scalar `oids` (a name the agent has no value for is absent from the map).
pub fn get_scalars(
    session: &mut dyn Session,
    oids: &[Oid],
    budget: &mut Budget,
) -> Result<BTreeMap<Oid, Value>, SnmpError> {
    let mut out = BTreeMap::new();
    let mut chunk_size = MAX_GET_CHUNK;
    let mut pending: Vec<Oid> = oids.to_vec();
    while !pending.is_empty() {
        let n = chunk_size.min(pending.len());
        let chunk: Vec<Oid> = pending[..n].to_vec();
        budget.request()?;
        let response = session.exchange(RequestKind::Get, &chunk, chunk.len())?;
        budget.take(response.varbinds.len())?;
        match response.error_status {
            ERR_TOO_BIG => {
                if n == 1 {
                    return Err(SnmpError("too_big"));
                }
                chunk_size = (n / 2).max(1);
                continue;
            }
            ERR_NO_SUCH_NAME => {
                // a v1-style agent names the binding it has no value for: leave it out, ask the rest
                let at = response.error_index as usize;
                if at == 0 || at > chunk.len() {
                    return Err(SnmpError("response"));
                }
                pending.remove(at - 1);
                continue;
            }
            _ => check_status(&response)?,
        }
        if response.varbinds.len() != chunk.len()
            || response
                .varbinds
                .iter()
                .zip(&chunk)
                .any(|(vb, asked)| &vb.name != asked)
        {
            return Err(SnmpError("response"));
        }
        for vb in response.varbinds {
            if !vb.value.is_exception() && vb.value != Value::Null {
                out.insert(vb.name, vb.value);
            }
        }
        pending.drain(..n);
    }
    Ok(out)
}

/// The cells of one table: row index (the sub-identifiers after the column) -> one value per column,
/// in the order of the columns given.
#[derive(Debug, Default, PartialEq)]
pub struct Rows {
    pub rows: BTreeMap<Vec<u32>, Vec<Option<Value>>>,
    /// The `max_rows` cap cut the table.
    pub truncated: bool,
}

struct Column {
    base: Oid,
    cursor: Oid,
    last: Option<Oid>,
    done: bool,
}

/// Walk `columns` (each the OID of a table column, without an instance).
pub fn walk_table(
    session: &mut dyn Session,
    columns: &[Oid],
    max_rows: usize,
    max_repetitions: u32,
    budget: &mut Budget,
) -> Result<Rows, SnmpError> {
    let mut cols: Vec<Column> = columns
        .iter()
        .map(|c| Column {
            base: c.clone(),
            cursor: c.clone(),
            last: None,
            done: false,
        })
        .collect();
    let mut rows = Rows::default();
    let mut repetitions = max_repetitions.max(1);
    // a device that refuses GETBULK (an old or small agent) is walked with GETNEXT, one row a request
    let mut next_mode = false;
    while cols.iter().any(|c| !c.done) {
        // the columns of this request: the first MAX_COLUMNS_PER_REQUEST that are not done
        let group: Vec<usize> = (0..cols.len())
            .filter(|&i| !cols[i].done)
            .take(MAX_COLUMNS_PER_REQUEST)
            .collect();
        let names: Vec<Oid> = group.iter().map(|&i| cols[i].cursor.clone()).collect();
        let (kind, limit) = if next_mode {
            (RequestKind::GetNext, group.len())
        } else {
            (
                RequestKind::GetBulk {
                    non_repeaters: 0,
                    max_repetitions: repetitions,
                },
                group.len() * repetitions as usize,
            )
        };
        budget.request()?;
        let response = session.exchange(kind, &names, limit)?;
        budget.take(response.varbinds.len())?;
        match response.error_status {
            ERR_NO_ERROR => {}
            ERR_TOO_BIG => {
                if repetitions == 1 {
                    return Err(SnmpError("too_big"));
                }
                repetitions = (repetitions / 2).max(1);
                continue;
            }
            ERR_NO_SUCH_NAME if next_mode => {
                // v1-style end of a column under GETNEXT: the named binding has nothing after it
                let at = response.error_index as usize;
                if at == 0 || at > group.len() {
                    return Err(SnmpError("response"));
                }
                cols[group[at - 1]].done = true;
                continue;
            }
            _ if !next_mode => {
                next_mode = true;
                continue;
            }
            _ => check_status(&response)?,
        }
        if response.varbinds.is_empty() {
            // the agent has nothing more under these columns
            for &i in &group {
                cols[i].done = true;
            }
            continue;
        }
        let mut progress = false;
        for (position, vb) in response.varbinds.into_iter().enumerate() {
            let ci = group[position % group.len()];
            let col = &mut cols[ci];
            if col.done {
                continue;
            }
            if vb.value.is_exception() {
                col.done = true;
                progress = true;
                continue;
            }
            let Some(index) = vb.name.suffix_after(&col.base) else {
                col.done = true;
                progress = true;
                continue;
            };
            // strictly increasing, from the name the column was asked from and from the name before
            if vb.name <= col.cursor || col.last.as_ref().is_some_and(|l| vb.name <= *l) {
                return Err(SnmpError("walk_loop"));
            }
            let index = index.to_vec();
            if !rows.rows.contains_key(&index) {
                if rows.rows.len() >= max_rows {
                    rows.truncated = true;
                    col.done = true;
                    progress = true;
                    continue;
                }
                rows.rows.insert(index.clone(), vec![None; columns.len()]);
            }
            if let Some(cells) = rows.rows.get_mut(&index) {
                cells[ci] = Some(vb.value);
            }
            col.cursor = vb.name.clone();
            col.last = Some(vb.name);
            progress = true;
        }
        if !progress {
            return Err(SnmpError("walk_loop"));
        }
    }
    Ok(rows)
}
