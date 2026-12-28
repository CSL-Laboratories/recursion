//! Leaf-crate bench fixtures (T1a); cdylib PyO3 hot paths are measured by T1b pytest-codspeed.
pub fn sample_effect_card_bytes() -> &'static [u8] {
    br#"{
        "schema":"csl.effect-card/v1","canon":"rfc8785/v1","card_id":"18446744073709551615","issued_at_ms":42,
        "proposer":{"principal_id":"agent:writer","principal_kind":"agent","key_alg":"ed25519","pubkey_b64u":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"},
        "effect":{"action":"file.write","target":{"kind":"file","ref":"settings.json","oid":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"},
            "params":{"mode":"overwrite","text":"new","count":1},"reversible":true,
            "params_digest":"sha256:586f5f9197fd6de60cc7fb0d1549521b9d56ebdcc602c4cbd517a32872fdd6a0",
            "call_digest":"sha256:73376d6e3b153021af5e73b549a4a9b900dbb6f1d399dde2e82dd1b3dbae9c1e"},
        "gate":{"kind":"filesystem","risk":"medium"},
        "prose":{"policy":"collapsed","line_count":1,"lines":["Overwrite settings."],"digest":"sha256:dd7853b476efbb1b6233031da6172bdd648b29853e3ba1b53ff7683e358b940b"},
        "plan_assumptions":[{"id":"A1","code":"FILE_EXISTS","subject":"file:settings.json","expected":true,"check_id":"file.exists","status":"held"}],
        "binding":{"session_id":"17","branch_id":"23","epoch_id":"1","fork_nonce":"f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0",
            "verdict_binding_digest":"sha256:08ec0ea9fd8ef6a9677b5a88c6d95a20b1fbab0ce0052d3346fc924550c6d647"}
    }"#
}

pub fn sample_ring_payload() -> Vec<u8> {
    (0..4096).map(|i| (i % 251) as u8).collect()
}
