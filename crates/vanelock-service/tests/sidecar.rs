#[test]
fn cargo_provides_a_real_sibling_service_binary() {
    let binary = std::path::Path::new(env!("CARGO_BIN_EXE_vanelock-service"));
    assert!(binary.is_file());
    assert!(binary.metadata().unwrap().len() > 0);
    assert_eq!(binary.file_stem().unwrap(), "vanelock-service");
    assert_eq!(
        binary.canonicalize().unwrap(),
        vanelock_core::service_protocol::helper_path().unwrap()
    );
}
