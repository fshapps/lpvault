use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey};
use sha1::Sha1;

use crate::crypto::{
    cipher::{encrypt_blob_cbc, encrypt_form_cbc_b64, PrivateKey},
    kdf::{DecryptionKey, KEY_LEN},
};

pub const DEMO_EMAIL: &str = "demo@lpvault.local";
pub const DEMO_PASSWORD: &str = "demo-master-pass";
pub const DEMO_ITERATIONS: u32 = 10_000;

fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(tag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

fn push_item(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

struct AcctSpec<'a> {
    id: &'a str,
    name: &'a str,
    group: &'a str,
    url: &'a str,
    note: &'a str,
    fav: bool,
    username: &'a str,
    password: &'a str,
    pw_protect: bool,
    is_sn: bool,
    note_type: &'a str,
    totp: &'a str,
}

fn encode_acct(spec: &AcctSpec<'_>, key: &[u8; KEY_LEN]) -> Vec<u8> {
    let mut buf = Vec::new();
    let enc = |s: &str| {
        if s.is_empty() {
            Vec::new()
        } else {
            encrypt_blob_cbc(s.as_bytes(), key)
        }
    };

    push_item(&mut buf, spec.id.as_bytes()); // 0 id
    push_item(&mut buf, &enc(spec.name)); // 1 name
    push_item(&mut buf, &enc(spec.group)); // 2 group
    push_item(&mut buf, hex::encode(spec.url).as_bytes()); // 3 hex url
    push_item(&mut buf, &enc(spec.note)); // 4 extra
    push_item(&mut buf, if spec.fav { b"1" } else { b"0" }); // 5 fav
    push_item(&mut buf, b""); // 6 sharedfromaid
    push_item(&mut buf, &enc(spec.username)); // 7 username
    push_item(&mut buf, &enc(spec.password)); // 8 password
    push_item(&mut buf, if spec.pw_protect { b"1" } else { b"0" }); // 9 pwprotect
    push_item(&mut buf, b"0"); // 10 genpw
    push_item(&mut buf, if spec.is_sn { b"1" } else { b"0" }); // 11 sn
    push_item(&mut buf, b"1733900000"); // 12 last_touch
    for _ in 13..=25 {
        push_item(&mut buf, b"");
    }
    push_item(&mut buf, b""); // 26 attachkey
    push_item(&mut buf, b"0"); // 27 attachpresent
    push_item(&mut buf, b"0"); // 28 individualshare
    push_item(&mut buf, spec.note_type.as_bytes()); // 29 notetype (plaintext)
    push_item(&mut buf, b"0"); // 30 noalert
    push_item(&mut buf, b"1733950000"); // 31 last_modified_gmt
    push_item(&mut buf, b"0"); // 32 hasbeenshared
    push_item(&mut buf, b"1733950000"); // 33 last_pwchange_gmt
    push_item(&mut buf, b"1700000000"); // 34 created_gmt
    push_item(&mut buf, b"0"); // 35 vulnerable
    push_item(&mut buf, b"0"); // 36 pwch
    push_item(&mut buf, b"0"); // 37 breached
    push_item(&mut buf, b""); // 38 template
    push_item(&mut buf, &enc(spec.totp)); // 39 totp
    buf
}

/// Build a fully encrypted, protocol-accurate LastPass binary vault blob for `--demo` mode and tests.
///
/// Includes personal logins, TOTP 2FA secrets, secure notes, payment card, SSH key, and an
/// RSA-OAEP encrypted `SHAR` shared folder containing shared team credentials.
pub fn build_demo_vault_blob(decryption_key: &DecryptionKey) -> (Vec<u8>, PrivateKey) {
    let mut out = Vec::new();
    push_chunk(&mut out, b"LPAV", b"42");
    push_chunk(&mut out, b"LOCL", b"1");

    let key = decryption_key.as_bytes();
    let personal_items = [
        AcctSpec {
            id: "1001",
            name: "GitHub",
            group: "Development",
            url: "https://github.com/login",
            note: "Personal developer account with hardware backup keys stored in safe.",
            fav: true,
            username: "ada@lovelace.dev",
            password: "K9#vP2!mX8@qL4$wR7&n",
            pw_protect: false,
            is_sn: false,
            note_type: "",
            totp: "JBSWY3DPEHPK3PXP",
        },
        AcctSpec {
            id: "1002",
            name: "Fastmail",
            group: "Email",
            url: "https://app.fastmail.com",
            note: "Primary email account. Recovery phrase stored offline.",
            fav: true,
            username: "ada@fastmail.com",
            password: "Timber-Aurora-7-Cobalt-Glacier",
            pw_protect: false,
            is_sn: false,
            note_type: "",
            totp: "otpauth://totp/Fastmail:ada@fastmail.com?secret=GEZDGNBVGY3TQOJQ&issuer=Fastmail&digits=6&period=30",
        },
        AcctSpec {
            id: "1003",
            name: "AWS Console (Sandbox)",
            group: "Development",
            url: "https://console.aws.amazon.com",
            note: "Account ID: 1234-5678-9012\nRegion: us-west-2",
            fav: false,
            username: "ada-admin",
            password: "vT6!eB9#hM3$kZ8^pN2*",
            pw_protect: true,
            is_sn: false,
            note_type: "",
            totp: "MFRGGZDFMZTWQ2LK",
        },
        AcctSpec {
            id: "1004",
            name: "Ubuntu One",
            group: "Linux",
            url: "https://login.ubuntu.com",
            note: "Snapcraft & Launchpad SSO",
            fav: false,
            username: "ada@lovelace.dev",
            password: "pQ4@wE8#rT2$yU6%iO9^",
            pw_protect: false,
            is_sn: false,
            note_type: "",
            totp: "",
        },
        AcctSpec {
            id: "1005",
            name: "Corporate Travel Visa",
            group: "Finance",
            url: "http://sn",
            note: "NoteType:Payment Card\nName on Card:Ada Lovelace\nType:Visa\nNumber:4242 4242 4242 4242\nSecurity Code:842\nStart Date:January,2024\nExpiration Date:December,2029\nNotes:Expense reports due on Fridays.",
            fav: true,
            username: "",
            password: "",
            pw_protect: false,
            is_sn: true,
            note_type: "Payment Card",
            totp: "",
        },
        AcctSpec {
            id: "1006",
            name: "Home Lab Wi-Fi",
            group: "Linux",
            url: "http://sn",
            note: "NoteType:Wi-Fi Password\nSSID:Lovelace-5G\nPassword:Cedar-Nebula-4-Quartz\nConnection Type:WPA3-Personal\nNotes:VLAN 10 management subnet.",
            fav: false,
            username: "",
            password: "",
            pw_protect: false,
            is_sn: true,
            note_type: "Wi-Fi Password",
            totp: "",
        },
        AcctSpec {
            id: "1007",
            name: "Recovery Codes Backup",
            group: "Personal",
            url: "http://sn",
            note: "Emergency 2FA backup codes:\n- 4829-1920\n- 9931-4402\n- 7164-8821\nKeep encrypted at all times.",
            fav: false,
            username: "",
            password: "",
            pw_protect: true,
            is_sn: true,
            note_type: "",
            totp: "",
        },
    ];

    for spec in &personal_items {
        let acct = encode_acct(spec, key);
        push_chunk(&mut out, b"ACCT", &acct);
    }

    // Add a real RSA-2048 encrypted SHAR shared folder
    let mut rng = OsRng;
    let rsa_key = RsaPrivateKey::new(&mut rng, 2048).expect("RSA keygen succeeds");
    let share_key: [u8; KEY_LEN] = [0x5a; KEY_LEN];
    let share_key_hex = hex::encode(share_key);
    let enc_share_key = rsa_key
        .to_public_key()
        .encrypt(&mut rng, Oaep::new::<Sha1>(), share_key_hex.as_bytes())
        .expect("RSA encrypt succeeds");

    let mut shar = Vec::new();
    push_item(&mut shar, b"9001"); // share id
    push_item(&mut shar, hex::encode(enc_share_key).as_bytes()); // RSA-encrypted share key
    push_item(
        &mut shar,
        encrypt_form_cbc_b64(b"Shared-Engineering", &share_key).as_bytes(),
    ); // share name
    push_item(&mut shar, b"0"); // readonly
    push_item(&mut shar, b"1"); // can_administer
    push_item(&mut shar, b"1"); // give
    push_item(&mut shar, b"non-key-metadata"); // field 6 metadata (verifies RSA field 1 takes priority)
    push_chunk(&mut out, b"SHAR", &shar);

    let shared_items = [
        AcctSpec {
            id: "2001",
            name: "Production Postgres",
            group: "Databases",
            url: "https://db.internal.example.com",
            note: "Read-replica credentials for incident triage.",
            fav: false,
            username: "readonly_ops",
            password: "9$mK2#xP8!vL5@qN3&zW",
            pw_protect: false,
            is_sn: false,
            note_type: "",
            totp: "",
        },
        AcctSpec {
            id: "2002",
            name: "CI Deploy SSH Key",
            group: "Infrastructure",
            url: "http://sn",
            note: "NoteType:SSH Key\nBit Strength:4096\nFormat:OpenSSH\nHostname:deploy.internal.example.com\nPublic Key:ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKeyForLPVaultTesting deploy@ci\nPassphrase:Maple-Falcon-9-Granite\nNotes:Rotated quarterly.",
            fav: false,
            username: "",
            password: "",
            pw_protect: false,
            is_sn: true,
            note_type: "SSH Key",
            totp: "",
        },
    ];

    for spec in &shared_items {
        let acct = encode_acct(spec, &share_key);
        push_chunk(&mut out, b"ACCT", &acct);
    }

    // Add a second read-only SHAR shared folder to test read-only UI guards
    let ro_share_key: [u8; KEY_LEN] = [0x3c; KEY_LEN];
    let ro_enc_share_key = rsa_key
        .to_public_key()
        .encrypt(
            &mut rng,
            Oaep::new::<Sha1>(),
            hex::encode(ro_share_key).as_bytes(),
        )
        .expect("RSA encrypt succeeds");
    let mut ro_shar = Vec::new();
    push_item(&mut ro_shar, b"9002"); // share id
    push_item(&mut ro_shar, hex::encode(ro_enc_share_key).as_bytes());
    push_item(
        &mut ro_shar,
        encrypt_form_cbc_b64(b"Shared-Finance", &ro_share_key).as_bytes(),
    );
    push_item(&mut ro_shar, b"1"); // readonly
    push_item(&mut ro_shar, b"0"); // can_administer
    push_chunk(&mut out, b"SHAR", &ro_shar);

    let ro_item = AcctSpec {
        id: "2003",
        name: "Expense Portal (View Only)",
        group: "Accounting",
        url: "https://expenses.internal.example.com",
        note: "Shared read-only login for monthly reporting.",
        fav: false,
        username: "finance-viewer",
        password: "R7!pL3#qW9@xN5$kM2&v",
        pw_protect: false,
        is_sn: false,
        note_type: "",
        totp: "",
    };
    push_chunk(&mut out, b"ACCT", &encode_acct(&ro_item, &ro_share_key));

    (out, PrivateKey::from_rsa(rsa_key))
}
