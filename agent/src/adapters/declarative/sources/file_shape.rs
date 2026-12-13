//! What the tail has read of a file (VEZHA-208 S4c-2): the SHAPE of the part it has seen, so that a file that
//! was truncated in place and then grew past the position the tail holds is noticed.
//!
//! The size rule of the tail ("the file is shorter than my position: start again") is blind to the common
//! case of `copytruncate`: the rotator copies the file away and truncates it, the application goes on
//! writing, and by the next look the file is longer than the old position again. Measured on the local
//! stack (finding 4 of the E2E run): 12 of 150 lines lost, because the tail went on from the old position of
//! the NEW content. Same inode, same volume and file index, larger than the position: nothing in the
//! identity or the size says "another file".
//!
//! What does: the bytes. A log is append only, so the bytes just BEFORE the position the tail holds
//! (the last [`WINDOW_BYTES`] it read) are still in the file at the same place, and so are the first
//! [`HEAD_BYTES`]. If either differs, the content under the position is not the content that was read: the
//! file was rewritten, and the tail starts again from its beginning. Two positional reads of a few hundred
//! bytes a run.
//!
//! What it does not see (and the header of `log_parse.rs` says): a rewrite that leaves both windows
//! byte-identical (a log that is one line repeated, with no time or counter in it, so that the new content
//! at the position equals the old); a writer that fills a pre-extended file with zeros first and the real
//! text after (the window would change under the tail without a truncation: the tail would read the file
//! again). Neither is a log an operator parses with a pattern.

use std::fs::File;
use std::io;

/// How many bytes before the position are kept and compared.
pub const WINDOW_BYTES: usize = 256;
/// How many bytes of the beginning of the file are kept and compared.
pub const HEAD_BYTES: usize = 64;

/// Read up to `buf.len()` bytes at `offset` without moving the position of the handle for the caller (on
/// Windows a positional read moves it, so it is put back). The number of bytes read: fewer than asked only at
/// the end of the file.
pub fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            match file.read_at(&mut buf[done..], offset + done as u64) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut handle = file;
        let pos = handle.stream_position()?;
        let result = (|| {
            handle.seek(SeekFrom::Start(offset))?;
            let mut done = 0;
            while done < buf.len() {
                match handle.read(&mut buf[done..]) {
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(done)
        })();
        let _ = handle.seek(SeekFrom::Start(pos));
        result
    }
}

/// The bytes of the file the tail holds that are checked at the start of a run.
#[derive(Debug, Default, Clone)]
pub struct Shape {
    /// The first bytes of the file (fewer while the file is short; grows to [`HEAD_BYTES`]).
    head: Vec<u8>,
    /// The last bytes read: the file's bytes `[position - window.len(), position)`.
    window: Vec<u8>,
}

impl Shape {
    /// Bytes the tail has just read, in order, from the position it held: the window moves on.
    pub fn read(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
        if self.window.len() > WINDOW_BYTES {
            let cut = self.window.len() - WINDOW_BYTES;
            self.window.drain(..cut);
        }
    }

    /// The tail was put at `pos` without reading (the first run starts at the end of the file): the window
    /// is what is just before it.
    pub fn at(&mut self, file: &File, pos: u64) {
        self.window.clear();
        let keep = (WINDOW_BYTES as u64).min(pos);
        let mut buf = vec![0u8; keep as usize];
        if let Ok(n) = read_at(file, pos - keep, &mut buf) {
            buf.truncate(n);
            self.window = buf;
        }
    }

    /// Note the beginning of the file while it is short: it is kept as it was first seen and only
    /// extended (a head that is not an extension of the one held is a rewrite, which `rewritten` finds).
    pub fn note_head(&mut self, file: &File) {
        if self.head.len() >= HEAD_BYTES {
            return;
        }
        let mut buf = [0u8; HEAD_BYTES];
        if let Ok(n) = read_at(file, 0, &mut buf) {
            if n > self.head.len() && buf[..n].starts_with(&self.head) {
                self.head = buf[..n].to_vec();
            }
        }
    }

    /// Is what the tail has read no longer in the file where it was read? `pos` is the position of the
    /// handle. A read that fails is no evidence.
    pub fn rewritten(&self, file: &File, pos: u64) -> bool {
        let len = file.metadata().map(|m| m.len()).unwrap_or(pos);
        if len < pos {
            return true;
        }
        if !self.window.is_empty() {
            if let Some(at) = pos.checked_sub(self.window.len() as u64) {
                let mut buf = vec![0u8; self.window.len()];
                match read_at(file, at, &mut buf) {
                    Ok(n) if n < buf.len() || buf != self.window => return true,
                    _ => {}
                }
            }
        }
        if !self.head.is_empty() {
            let mut buf = vec![0u8; self.head.len()];
            match read_at(file, 0, &mut buf) {
                Ok(n) if n < buf.len() || buf != self.head => return true,
                _ => {}
            }
        }
        false
    }

    #[cfg(test)]
    pub fn window(&self) -> &[u8] {
        &self.window
    }

    #[cfg(test)]
    pub fn head(&self) -> &[u8] {
        &self.head
    }
}
