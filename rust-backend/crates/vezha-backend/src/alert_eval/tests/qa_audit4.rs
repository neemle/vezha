//! AUDIT-4 QA (VEZHA-208), finding N2 of AUDIT-3, at the backend: the address check of a notification channel (`is_mailable_address`, the call the
//! channel routes make) on the colon / bracket shapes. The backend has no check of its own: it asks the adapter's parser, so a plant in the
//! adapter must show here. Shapes that lettre 0.11.24 refused are refused; the quoted local part with a colon and the display name with a colon
//! stay accepted (the rule is about the DOMAIN). A child module of the evaluator tests.

use crate::channel_config::is_mailable_address;

#[test]
fn a_domain_with_a_colon_or_a_bracket_is_not_a_mailable_address_whatever_its_spelling() {
    for refused in [
        "a@::1",
        "a@::",
        "a@1::",
        "a@2001:db8::1",
        "a@::ffff:1.2.3.4",
        "a@1:2:3:4:5:6:7:8",
        "a@1:2:3:4:5:6:1.2.3.4",
        "a@fe80::1.2",
        "a@[::1]",
        "a@[IPv6:::1]",
        "a@[IPv6:2001:db8::1]",
        "a@[1.2.3.4]",
        "<a@::1.5>",
        "Name <a@::1.5>",
        "\"x:y\" <a@::1.5>",
        "\"a:b\"@::1.5",
        "\"a:b\"@[1.2.3.4]",
        "a@example.test:25",
        "a@b.test:",
        "a@b.test:25:",
        "a@[example.test:25]",
        // the same shapes as a PRIVATE address of an internal host name never reach the budgets either
        "a@1.2:3.4",
    ] {
        assert!(!is_mailable_address(refused), "{refused:?} must be refused");
    }
}

#[test]
fn a_colon_outside_the_domain_and_a_plain_domain_are_still_mailable() {
    for accepted in [
        "a@example.test",
        "a@1.2.3.4.test",
        "a@xn--bcher-kva.example",
        "a@b\u{fc}cher.example",
        "Name <a@example.test>",
        "\"x:y\" <a@example.test>",
        "\"a:b\"@example.test",
        "\"::1\"@example.test",
        "\"a@::1\"@example.test",
        "\"a b:c\"@example.test",
    ] {
        assert!(
            is_mailable_address(accepted),
            "{accepted:?} must be accepted"
        );
    }
}
