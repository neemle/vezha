use crate::subjects::{Subject, SubjectError, SubjectPattern};

fn subject(text: &str) -> Subject {
    Subject::new(text).unwrap()
}

fn pattern(text: &str) -> SubjectPattern {
    SubjectPattern::new(text).unwrap()
}

#[test]
fn a_subject_keeps_its_text_byte_for_byte() {
    let s = subject("a.b-c.D_9");
    assert_eq!(s.as_str(), "a.b-c.D_9");
    assert_eq!(s.to_string(), "a.b-c.D_9");
}

#[test]
fn a_subject_refuses_what_is_not_a_subject() {
    assert_eq!(Subject::new(""), Err(SubjectError::Empty));
    assert_eq!(Subject::new("a..b"), Err(SubjectError::EmptyToken));
    assert_eq!(Subject::new(".a"), Err(SubjectError::EmptyToken));
    assert_eq!(Subject::new("a."), Err(SubjectError::EmptyToken));
    assert_eq!(Subject::new("a b"), Err(SubjectError::Whitespace));
    assert_eq!(Subject::new("a\tb"), Err(SubjectError::Whitespace));
    assert_eq!(Subject::new("a\nb"), Err(SubjectError::Whitespace));
    assert_eq!(Subject::new("a.*"), Err(SubjectError::WildcardInSubject));
    assert_eq!(Subject::new("a.>"), Err(SubjectError::WildcardInSubject));
    assert_eq!(Subject::new("a*b"), Err(SubjectError::MisplacedWildcard));
}

#[test]
fn a_pattern_refuses_a_wildcard_that_is_not_a_whole_token() {
    assert_eq!(SubjectPattern::new(""), Err(SubjectError::Empty));
    assert_eq!(
        SubjectPattern::new("a.b*"),
        Err(SubjectError::MisplacedWildcard)
    );
    assert_eq!(
        SubjectPattern::new("a.>.b"),
        Err(SubjectError::MisplacedWildcard)
    );
    assert_eq!(
        SubjectPattern::new("a.>b"),
        Err(SubjectError::MisplacedWildcard)
    );
    assert_eq!(SubjectPattern::new("a..b"), Err(SubjectError::EmptyToken));
    assert!(SubjectPattern::new("*").is_ok());
    assert!(SubjectPattern::new(">").is_ok());
    assert!(SubjectPattern::new("a.*.c.>").is_ok());
}

#[test]
fn an_exact_pattern_matches_only_its_subject() {
    let p = pattern("vz.cmd.7");
    assert!(p.matches(&subject("vz.cmd.7")));
    assert!(!p.matches(&subject("vz.cmd.8")));
    assert!(!p.matches(&subject("vz.cmd")));
    assert!(!p.matches(&subject("vz.cmd.7.x")));
}

#[test]
fn star_is_exactly_one_token() {
    let p = pattern("a.*.c");
    assert!(p.matches(&subject("a.b.c")));
    assert!(!p.matches(&subject("a.c")));
    assert!(!p.matches(&subject("a.b.b.c")));
    assert!(!p.matches(&subject("a.b.d")));
}

#[test]
fn greater_than_is_one_or_more_trailing_tokens() {
    let p = pattern("a.b.>");
    assert!(p.matches(&subject("a.b.c")));
    assert!(p.matches(&subject("a.b.c.d.e")));
    assert!(!p.matches(&subject("a.b")), "`>` needs at least one token");
    assert!(!p.matches(&subject("a.x.c")));
    assert!(pattern(">").matches(&subject("anything.at.all")));
}

#[test]
fn a_pattern_made_from_a_subject_is_that_subject() {
    let s = subject("one.two");
    let p = SubjectPattern::from(&s);
    assert_eq!(p.as_str(), "one.two");
    assert!(p.matches(&s));
    assert_eq!(SubjectPattern::exact(&s), p);
}
