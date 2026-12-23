fn main() {
    match clavely::cli::run(std::env::args().skip(1)) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("clavely: error: {}", err);
            std::process::exit(err.code);
        }
    }
}
