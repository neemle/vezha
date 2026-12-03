//! VEZHA-26 R4a (G3): the wipe of a password held for the RDP login. The wipe is observed on a
//! buffer the test still owns (`Wiping(&mut bytes[..])`), so no test reads freed memory.

use super::secret::{wipe_bytes, Secret, Wiping};

#[test]
fn wipe_bytes_zeroes_every_byte_and_leaves_an_empty_slice_alone() {
    let mut buf = *b"S3cr3t p@ss \xF0\x9F\x94\x91";
    let len = buf.len();
    wipe_bytes(&mut buf);
    assert_eq!(buf.to_vec(), vec![0u8; len]);
    let mut empty: [u8; 0] = [];
    wipe_bytes(&mut empty);
}

#[test]
fn a_wiping_buffer_is_zero_after_its_drop() {
    let mut buf = *b"hunter2";
    {
        let held = Wiping(&mut buf[..]);
        assert_eq!(&held.0[..], b"hunter2", "intact while held");
    }
    assert_eq!(buf, [0u8; 7], "wiped by the drop");
}

#[test]
fn a_wiping_buffer_wipes_a_vec_in_place_without_moving_it() {
    // What `Secret` is made of: a Vec<u8>. Its bytes are overwritten where they are.
    let mut v = b"hunter2".to_vec();
    let ptr = v.as_ptr();
    let capacity = v.capacity();
    {
        let held = Wiping(&mut v);
        assert_eq!(held.0.as_ptr(), ptr);
    }
    assert_eq!(v, [0u8; 7]);
    assert_eq!(
        (v.as_ptr(), v.capacity()),
        (ptr, capacity),
        "wiped in place: no reallocation"
    );
}

#[test]
fn a_secret_hands_back_exactly_what_it_was_given() {
    let text = "p\u{e4}ss w\u{f6}rd \u{1f511} \\ \" \t".to_owned();
    let s = Secret::new(text.clone());
    assert_eq!(s.as_str(), text);
    assert_eq!(s.len(), text.len());
    assert!(!s.is_empty());
    assert!(s == text.as_str());
    assert!(!(s == "other"));
    let empty = Secret::new(String::new());
    assert!(empty.is_empty());
    assert_eq!(empty.as_str(), "");
}

#[test]
fn a_secret_takes_the_buffer_of_the_string_it_is_given() {
    // No copy: the one allocation of the password is the one that is wiped.
    let text = String::from("a password that is long enough to live on the heap");
    let ptr = text.as_ptr();
    let s = Secret::new(text);
    assert_eq!(s.as_str().as_ptr(), ptr);
}

#[test]
fn a_secret_never_prints_itself() {
    let s = Secret::new("never-print-me-0451".to_owned());
    for text in [format!("{s:?}"), format!("{s:#?}")] {
        assert!(!text.contains("never-print-me"), "{text}");
        assert!(text.contains("redacted"), "{text}");
    }
}
