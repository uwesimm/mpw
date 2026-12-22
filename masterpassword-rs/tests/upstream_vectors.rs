//! Published test vectors from the official Master Password reference
//! implementation (Lyndir/MasterPassword, `platform-independent/c/cli/
//! mpw_tests.xml`, algorithm version 3), transcribed verbatim with their
//! case ids. The upstream defaults are:
//!
//! - fullName: `Robert Lee Mitchell`
//! - masterPassword: `banana colored duckling`
//! - siteName: `masterpasswordapp.com`
//! - siteCounter: 1
//! - keyPurpose: Authentication (`a`)
//! - resultType: Long (`l`)
//!
//! Each case below overrides exactly the elements listed in its comment.
//! Upstream result-type names map to template chars: Long→l, Maximum→x,
//! Medium→m, Short→s, Basic→b, PIN→p, Name→n, Phrase→P.
//!
//! Attribution: Master Password is © Maarten Billemont; these test *data*
//! vectors are used here as fixtures under fair-use for interoperability
//! testing, no GPL code is copied.

use masterpassword_rs::generate_password;

const DEFAULT_FULL_NAME: &str = "Robert Lee Mitchell";
const DEFAULT_MASTER_PASSWORD: &str = "banana colored duckling";
const DEFAULT_SITE_NAME: &str = "masterpasswordapp.com";
const DEFAULT_COUNTER: u32 = 1;

struct Vector {
    id: &'static str,
    master_password: &'static str,
    full_name: &'static str,
    site_name: &'static str,
    counter: u32,
    context: &'static str,
    usage: char,
    template: char,
    expected: &'static str,
}

/// The upstream `default` case with algorithm 3 and one result type applied.
const fn v3(id: &'static str, template: char, expected: &'static str) -> Vector {
    Vector {
        id,
        master_password: DEFAULT_MASTER_PASSWORD,
        full_name: DEFAULT_FULL_NAME,
        site_name: DEFAULT_SITE_NAME,
        counter: DEFAULT_COUNTER,
        context: "",
        usage: 'a',
        template,
        expected,
    }
}

fn vectors() -> Vec<Vector> {
    vec![
        // v3: resultType Long (default)
        v3("v3", 'l', "Jejr5[RepuSosp"),
        // v3_mb_fullName: fullName "⛄"
        Vector {
            full_name: "⛄",
            ..v3("v3_mb_fullName", 'l', "NopaDajh8=Fene")
        },
        // v3_mb_masterPassword: masterPassword "⛄"
        Vector {
            master_password: "⛄",
            ..v3("v3_mb_masterPassword", 'l', "QesuHirv5-Xepl")
        },
        // v3_mb_siteName: siteName "⛄"
        Vector {
            site_name: "⛄",
            ..v3("v3_mb_siteName", 'l', "LiheCuwhSerz6)")
        },
        // v3_loginName: keyPurpose Identification (`i`), resultType Name (`n`)
        Vector {
            usage: 'i',
            ..v3("v3_loginName", 'n', "wohzaqage")
        },
        // v3_securityAnswer: keyPurpose Recovery (`r`), resultType Phrase (`P`)
        Vector {
            usage: 'r',
            ..v3("v3_securityAnswer", 'P', "xin diyjiqoja hubu")
        },
        // v3_securityAnswer_context: adds keyContext "question"
        Vector {
            usage: 'r',
            context: "question",
            ..v3("v3_securityAnswer_context", 'P', "xogx tem cegyiva jab")
        },
        // v3_type_maximum: resultType Maximum (`x`)
        v3("v3_type_maximum", 'x', "W6@692^B1#&@gVdSdLZ@"),
        // v3_type_medium: resultType Medium (`m`)
        v3("v3_type_medium", 'm', "Jej2$Quv"),
        // v3_type_basic: resultType Basic (`b`)
        v3("v3_type_basic", 'b', "WAo2xIg6"),
        // v3_type_short: resultType Short (`s`)
        v3("v3_type_short", 's', "Jej2"),
        // v3_type_pin: resultType PIN (`p`)
        v3("v3_type_pin", 'p', "7662"),
        // v3_type_name: resultType Name (`n`)
        v3("v3_type_name", 'n', "jejraquvo"),
        // v3_type_phrase: resultType Phrase (`P`)
        v3("v3_type_phrase", 'P', "jejr quv cabsibu tam"),
        // v3_counter_ceiling: siteCounter 4294967295
        Vector {
            counter: 4294967295,
            ..v3("v3_counter_ceiling", 'l', "XambHoqo6[Peni")
        },
    ]
}

#[test]
fn upstream_v3_vectors() {
    for case in vectors() {
        let pw = generate_password(
            case.master_password,
            case.full_name,
            case.site_name,
            case.counter,
            case.context,
            case.usage,
            case.template,
            None,
        )
        .unwrap_or_else(|e| panic!("{}: derivation failed: {e:#}", case.id));
        assert_eq!(pw, case.expected, "upstream vector {} mismatch", case.id);
    }
}
