fn main() {
    println!("{}", raventrace_api::openapi().to_pretty_json().unwrap());
}
