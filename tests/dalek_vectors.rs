//! Known-answer tests for the curve primitives (RFC 8032, RFC 7748).
//!
//! Pinned when moving to ed25519-dalek 3 / x25519-dalek 3 / curve25519-dalek 5:
//! the math is unchanged, so every stored key, signature and key wrap made with
//! the 2.x crates must produce the same bytes. These vectors would catch any
//! change in how a key is derived from its seed or how a shared secret is made.

fn h(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

#[test]
fn ed25519_public_key_from_seed_rfc8032_test_1() {
    let sk = ed25519_dalek::SigningKey::from_bytes(&h(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    assert_eq!(
        sk.verifying_key().to_bytes(),
        h("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );
}

#[test]
fn x25519_shared_secret_rfc7748_section_6_1() {
    let alice = x25519_dalek::StaticSecret::from(h(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = x25519_dalek::StaticSecret::from(h(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let alice_pub = x25519_dalek::PublicKey::from(&alice);
    let bob_pub = x25519_dalek::PublicKey::from(&bob);
    assert_eq!(
        alice_pub.to_bytes(),
        h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob_pub.to_bytes(),
        h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let expected = h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(alice.diffie_hellman(&bob_pub).to_bytes(), expected);
    assert_eq!(bob.diffie_hellman(&alice_pub).to_bytes(), expected);
}
