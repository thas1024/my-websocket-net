//! One-shot deployment helper for machines where security software blocks the
//! daemon from writing `*ca*.pem` itself.
//!
//! Prints a freshly generated HTTP-inbound CA to stdout: the PKCS#8 key first,
//! then the self-signed certificate. Both PEM blocks have distinct BEGIN
//! markers, so a trusted shell can split them into the two files the client
//! expects (`http_inbound.ca_key`, then `http_inbound.ca_cert`). The client
//! treats the key file as authoritative and rebuilds the certificate from it;
//! with byte-identical files on disk it never needs to write.
//!
//! ```text
//! cargo build --release --offline -p wsnet-node --example dump-ca
//! target/release/examples/dump-ca.exe > /tmp/ca-all.txt
//! awk '/BEGIN PRIVATE KEY/,/END PRIVATE KEY/' /tmp/ca-all.txt > ca-key.pem
//! awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' /tmp/ca-all.txt > ca.pem
//! ```
fn main() {
    let ca = wsnet_node::LocalCa::generate().expect("generate the local CA");
    print!("{}", ca.key_pem());
    print!("{}", ca.cert_pem());
}
