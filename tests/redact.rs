use clavely::redact::Redactor;

fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(n, s)| (n.to_string(), s.to_string()))
        .collect()
}

fn run(redactor: &mut Redactor, chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend(redactor.push(chunk));
    }
    out.extend(redactor.finish());
    out
}

#[test]
fn replaces_simple_value() {
    let mut r = Redactor::new(&pairs(&[("API_KEY", "s3cr3t")]));
    let out = run(&mut r, &[b"token: s3cr3t!\n"]);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "token: [redacted:API_KEY]!\n"
    );
}

#[test]
fn replaces_value_split_across_chunks() {
    let mut r = Redactor::new(&pairs(&[("API_KEY", "s3cr3t")]));
    let out = run(&mut r, &[b"s3cr", b"3t is ", b"here"]);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "[redacted:API_KEY] is here"
    );
}

#[test]
fn handles_multiple_and_overlapping_values_longest_first() {
    let mut r = Redactor::new(&pairs(&[("SHORT", "abc"), ("LONG", "abcdef")]));
    assert_eq!(
        String::from_utf8(run(&mut r, &[b"abcdef abc abcd"])).unwrap(),
        "[redacted:LONG] [redacted:SHORT] [redacted:SHORT]d"
    );
}

#[test]
fn deterministic_label_when_two_names_share_a_value() {
    let mut r = Redactor::new(&pairs(&[("B_KEY", "same"), ("A_KEY", "same")]));
    assert_eq!(
        String::from_utf8(run(&mut r, &[b"same"])).unwrap(),
        "[redacted:A_KEY]"
    );
}

#[test]
fn handles_multiline_values() {
    let mut r = Redactor::new(&pairs(&[("CERT", "line1\nline2")]));
    assert_eq!(
        String::from_utf8(run(&mut r, &[b"x line1", b"\nline2 y"])).unwrap(),
        "x [redacted:CERT] y"
    );
}

#[test]
fn single_byte_value_is_redacted_everywhere() {
    let mut r = Redactor::new(&pairs(&[("X", "a")]));
    assert_eq!(
        String::from_utf8(run(&mut r, &[b"banana"])).unwrap(),
        "b[redacted:X]n[redacted:X]n[redacted:X]"
    );
}

#[test]
fn non_utf8_bytes_pass_through() {
    let mut r = Redactor::new(&pairs(&[("K", "secret")]));
    let out = run(&mut r, &[b"\xff\xfe secret \x00"]);
    let mut expected = vec![0xff, 0xfe, b' '];
    expected.extend_from_slice(b"[redacted:K] ");
    expected.push(0x00);
    assert_eq!(out, expected);
}

#[test]
fn no_values_or_empty_values_pass_through() {
    let mut r = Redactor::new(&[]);
    assert_eq!(run(&mut r, &[b"abc"]), b"abc");
    let mut r = Redactor::new(&pairs(&[("EMPTY", "")]));
    assert_eq!(run(&mut r, &[b"abc"]), b"abc");
}

#[test]
fn value_at_end_of_stream_is_flushed_on_finish() {
    let mut r = Redactor::new(&pairs(&[("K", "secret")]));
    let mut out = r.push(b"prefix se");
    out.extend(r.push(b"cret"));
    assert!(out.starts_with(b"prefix "));
    out.extend(r.finish());
    assert_eq!(out, b"prefix [redacted:K]");
}
