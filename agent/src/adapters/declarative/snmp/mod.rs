//! SNMP for the declarative engine (VEZHA-208 S4b): the `snmp` source kind, SNMP v2c, READ ONLY, with
//! a BER codec written by hand (no ASN.1 or SNMP crate: the dependency set of the agent is unchanged,
//! and the parser of a hostile device's answer is code this project owns, bounds and fuzzes).
//!
//! * [`oid`], [`ber`], [`message`]: the codec. Only GetRequest, GetNextRequest and GetBulkRequest go out
//!   (a closed enum: there is no way to build a write), only a GetResponse of version 2c that echoes the
//!   community and a request id of the exchange comes in; sizes, depths, integer ranges and OID lengths
//!   are bounded and a declared length is checked against the bytes that exist before it is trusted;
//! * [`transport`]: one UDP socket per run to the operator's address, ids from the OS generator, the
//!   source of every datagram checked, retries at most twice, one deadline for the run;
//! * [`walk`]: GET and GETBULK table walks with the caps (varbinds a run, rows a table), loop
//!   detection and `tooBig` handling, over a `Session` so the same code runs over an in-memory MIB;
//! * [`expr`]: what an SNMP definition says (tables, the words of an `expr`), as data;
//! * [`config`]: what the operator says (target, community file, minimum interval): the only place a
//!   target or a credential comes from;
//! * [`counter`]: rates of Counter32 and Counter64 readings with wrap and reset;
//! * [`source`]: the `Source` the collector runs.
//!
//! The MIB profiles (interfaces, host resources, UCD-SNMP, system) are DATA in
//! `agent/collectors/catalog/snmp_*.toml`, written from the public RFCs, shipped disabled with no address.
//! No MIB parser is in the agent: a profile names numeric OIDs.
//!
//! Not here, on purpose: SNMPv1 and v3, SET, traps and informs (no listening socket), host names as
//! targets, SNMP over TCP or TLS.

pub mod ber;
pub mod config;
pub mod counter;
pub mod expr;
pub mod message;
pub mod oid;
pub mod source;
pub mod transport;
pub mod walk;

pub use config::SnmpBinding;
pub use expr::SnmpTable;

#[cfg(test)]
mod testkit;

#[cfg(test)]
mod codec_tests;
#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
pub mod profile_tests;
#[cfg(test)]
mod qa_tests;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod source_tests;
#[cfg(test)]
mod walk_tests;
