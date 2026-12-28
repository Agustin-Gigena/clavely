use clavely::access::{
    api_key_hash, folder_matches, generate_api_key, hash_owner_password, normalize_folder,
    parse_api_key, validate_key_name, verify_owner_password, AccessError, MIN_OWNER_PASSWORD_LEN,
};

#[test]
fn key_names_are_validated() {
    assert!(validate_key_name("agent-cursor").is_ok());
    assert!(validate_key_name("bot_1.prod").is_ok());
    assert!(validate_key_name("").is_err());
    assert!(validate_key_name("-bad").is_err());
    assert!(validate_key_name("has space").is_err());
    assert!(validate_key_name(&"a".repeat(65)).is_err());
}

#[test]
fn folder_paths_normalize_validate_and_match_subtrees() {
    assert_eq!(normalize_folder("").unwrap(), "");
    assert_eq!(normalize_folder("/").unwrap(), "");
    assert_eq!(
        normalize_folder("work/clients/acme").unwrap(),
        "work/clients/acme"
    );
    for bad in [
        "/work",
        "work/",
        "work//acme",
        "work/../acme",
        "work/./acme",
        "bad space",
        "a//b",
    ] {
        assert!(
            matches!(normalize_folder(bad), Err(AccessError::InvalidFolder)),
            "{bad}"
        );
    }
    assert!(folder_matches("", "work/clients/acme"));
    assert!(folder_matches("work", "work"));
    assert!(folder_matches("work", "work/clients/acme"));
    assert!(!folder_matches("work", "workshop"));
    assert!(!folder_matches("work/clients", "work"));
}

#[test]
fn folder_path_length_limits() {
    let segment = "a".repeat(64);
    assert!(normalize_folder(&segment).is_ok());
    assert!(matches!(
        normalize_folder(&"a".repeat(65)),
        Err(AccessError::InvalidFolder)
    ));
    let at_limit = format!("{segment}/{segment}/{segment}/{}", "b".repeat(61));
    assert_eq!(at_limit.len(), 256);
    assert_eq!(normalize_folder(&at_limit).unwrap(), at_limit);
    let too_long = format!("{segment}/{segment}/{segment}/{segment}");
    assert!(too_long.len() > 256);
    assert!(matches!(
        normalize_folder(&too_long),
        Err(AccessError::InvalidFolder)
    ));
}

#[test]
fn generated_api_keys_have_expected_format_and_hash() {
    let generated = generate_api_key();
    let token = &generated.token;
    assert!(token.starts_with("clv_"));
    assert_eq!(token.len(), 68);
    assert_eq!(generated.hash.len(), 32);
    assert_eq!(api_key_hash(token).unwrap(), generated.hash);
    assert_eq!(generated.public_key.len(), 32);
    assert_eq!(&*parse_api_key(token).unwrap(), &*generated.seed);
    assert!(matches!(
        api_key_hash("not-a-token"),
        Err(AccessError::InvalidApiKey)
    ));
    assert!(matches!(
        api_key_hash("clv_ABCDEF"),
        Err(AccessError::InvalidApiKey)
    ));
}

#[test]
fn owner_passwords_are_hashed_and_verified() {
    let short = "x".repeat(MIN_OWNER_PASSWORD_LEN - 1);
    assert!(matches!(
        hash_owner_password(&short),
        Err(AccessError::WeakOwnerPassword)
    ));
    let hash = hash_owner_password("correct horse battery staple").unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert!(verify_owner_password(&hash, "correct horse battery staple"));
    assert!(!verify_owner_password(&hash, "wrong horse battery staple"));
}
