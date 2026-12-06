//! The derivation is the wallet's backup format: a change to it would make a restore from the seed find nothing.
//! These vectors pin it (spec v1 in src/derive.rs). The scripts behind them were checked against the reference
//! implementation (tools/xcheck_reference.py). Never edit a vector to make a test pass.

use bitcoin::Network;
use pqsb::{derive, lock};

const W12: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const W24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

/// (words, passphrase, coin, level, index, address)
const VECTORS: &[(usize, &str, u32, u32, u32, &str)] = &[
    (12, "", 0, 64, 0, "bc1q8axn7yy8hluh5wpvq7fu9zwutefgc36ngtln2edr45j5ycq9d2dqmhmhrp"),
    (12, "", 0, 64, 1, "bc1qlccpeas0akup3vfpd0ehnafu5du85tng8enpt9vd5shvz9p0u0mqm7rfyz"),
    (12, "", 0, 64, 1000, "bc1qp33ujzemqjyl46d4524hqmjy8v6eq9549ju6akwtujywxrpntkvq4fywm5"),
    (12, "", 0, 72, 0, "bc1qwxzuq0mu0q6julhry04tm724y5edsh33la33z8uu5au8eluhggrsht5l8f"),
    (12, "", 0, 72, 1, "bc1qecg5ujlqha5paydtpz6jqhlq2rftxpugueve6jnqqzclqldwapsqqng9ce"),
    (12, "", 0, 72, 1000, "bc1qwwddx74w0pt4dg07hdhn2lwa3f5uyvx3xnz2s3c646svwh2zqc3qdnp7za"),
    (12, "", 0, 80, 0, "bc1qmg30htajwz3kvft3k3daqm532wrpfrh2yvrp8f5z3ytp2cqqmlcsvdp73n"),
    (12, "", 0, 80, 1, "bc1qtdhfc9px0wgejl6tt4fapy8dup2u0y4hl8dm82snnmheesu5925q48t6cj"),
    (12, "", 0, 80, 1000, "bc1q062dankdxxw0vrymgfdmk0fgr7k05q2glemtpvfq2tlx5tujmc8squlmlv"),
    (12, "", 0, 87, 0, "bc1qayxzuw0kftpuzvvpq7eqpjagmrckyafas7kyydjqdegljkgdjdsspxg5h9"),
    (12, "", 0, 87, 1, "bc1q3geae8w4h3cawyqpr2waz5wr62k78r6m2mzdupkm5g07xhxpx6lserp78h"),
    (12, "", 0, 87, 1000, "bc1qhhxvuxxjffxu5g0vry4kn5tutuz0ghc338y29uuelhxvlhxme37qy2evsd"),
    (12, "", 0, 88, 0, "bc1qkugfvx3awxek6x0c8wd8jwstzxw3t5zzzct0augkac8wsmqk8slsv7wmtk"),
    (12, "", 0, 88, 1, "bc1qhetm08u5hh9tflt3gffhrpnla0ea5c9clq6f8hfrytfk6xtazkvs5uxskz"),
    (12, "", 0, 88, 1000, "bc1q0s0y8vhul5w3gj606lrtej8rvq255enlq05r4xdvhn9kj5yjwq0qk8ve3m"),
    (12, "", 0, 95, 0, "bc1qz2v8ak6y7ccpde5kyd63cxg3xh8ey7vw4e2j785n40a0ukhfpfaqkftmlf"),
    (12, "", 0, 95, 1, "bc1qgv9w7ldxxumrps3xycyz0tcqycvv2ncr4gyvu6yhj8mmacc8f7xsc50wne"),
    (12, "", 0, 95, 1000, "bc1q95cua0ll8p3m7s4uyrkjr8x9v9u6jehk95yefce7au4klt7ukmlqp2l4vl"),
    (12, "", 1, 64, 0, "bcrt1q3ftq25lc4wu8y4sy4yvzqxhskf7mu4u5s89jwe8jp25neu5dgk0qxk8znk"),
    (12, "", 1, 64, 1, "bcrt1q7uswfg9vzp3v6emdrnwervjjvs8a3m9u9ntmqcxlxwrz24rg5dts5vlqkd"),
    (12, "", 1, 64, 1000, "bcrt1qtjzyr7r2dgru05chej0gvzsfjyy0aznce47xnr0xxv6rtaqlzqrq40ujxt"),
    (12, "", 1, 72, 0, "bcrt1qhy58vyxc8ummde8lsqq6p0zc4737qz547vrguhrh72hz9y49we4qmy7j73"),
    (12, "", 1, 72, 1, "bcrt1quzdlklveu2x0d4nmty7rl0x5pwmvcax6tgphgzs6vyx8cayh8zyswkjm3l"),
    (12, "", 1, 72, 1000, "bcrt1qeagsjfcjkh3ggy95vwug0s5azszmele2dylnaptschux3m430k3qqrg0tn"),
    (12, "", 1, 80, 0, "bcrt1qavej3xxamgwmlj39lj7fsk0gnv3acx7f8hk3dx3puvac9r5306jqxzgpzs"),
    (12, "", 1, 80, 1, "bcrt1qnwz9dh7z3qykjfu0yg3gmu774s9mlx89um6c4xjeamzeld0pyndsfs8yyr"),
    (12, "", 1, 80, 1000, "bcrt1qw93v05cg56r7pv2uvrejvkwfvzns6stw3l0ca0l9vumw39a700rsd7lhxw"),
    (12, "", 1, 87, 0, "bcrt1qf05g80s7eg03h64r29a8kp4r4x5w28j4awt9d48qf05ddhxgqsts2vy22y"),
    (12, "", 1, 87, 1, "bcrt1qq6q84g44r0rsardp8pnqvcn29v8855rkekgk7kafvlpxgsj9kqtqk9n6j2"),
    (12, "", 1, 87, 1000, "bcrt1qpqgnn7qvrw4fxdaa3wrcn5k0lqhyr74dj6tajgk47nkdwgyxnkfqctj98k"),
    (12, "", 1, 88, 0, "bcrt1qx9sh6a5rvvfyc52cfdhnhx2r4fpuwrhdrsvkl3xetl7jwwjjrhfqj73wrh"),
    (12, "", 1, 88, 1, "bcrt1qwuqc240nqv88xklzv4mg9qqf4fmh025h02w2j0j0p97qqrhk3wrqvf6gm8"),
    (12, "", 1, 88, 1000, "bcrt1qy9flzjvd0472tqklkztsx3v5f25vz6dy960a4nulu7z2zfk7zlnsumd2h2"),
    (12, "", 1, 95, 0, "bcrt1q0dv27n8vuy4aq7r5rpftwsh0s5atz2834qm6gqhzg3xwgpgferwse6xg77"),
    (12, "", 1, 95, 1, "bcrt1qrtllug7jfgkk3qerhyk2s6ps0lxdmyakkkrjjutgueara06pammss2djp0"),
    (12, "", 1, 95, 1000, "bcrt1qvenev7nqkt84exw6tqeyehefuuzj4tlgsrcfs8cwjnksq8yjj6hs7vspsh"),
    (24, "TREZOR", 0, 64, 0, "bc1q9hd939uqc66p8pj39vkdgj3zm4s0m6j6dv240zh7kecv9hvf45zsuek6s2"),
    (24, "TREZOR", 0, 64, 1, "bc1qdkdxz3e5a2hxdvtm7gh5rmcu0ys73jqv6ymf36jfy0k565hghhyshkxvjg"),
    (24, "TREZOR", 0, 64, 1000, "bc1qjq5fc9h5jq4qndlkya9tnynav89f56m4zg3gfd4d8xl39fyk32usnlmm66"),
    (24, "TREZOR", 0, 72, 0, "bc1qptzeat2ms7heqvrneqqrrkga7elhyfqsnk2dljcxmep7vatcl9qqca2jz7"),
    (24, "TREZOR", 0, 72, 1, "bc1qxggevceprtx74kk98dxdhqesjd9fwhnd6s4a5kjkw6jfcgu0fy9qfchehr"),
    (24, "TREZOR", 0, 72, 1000, "bc1qdx5lje6wgg0gq5dzyd58906guady2z20609eeu74l7hlyygwkgsqlprxk4"),
    (24, "TREZOR", 0, 80, 0, "bc1q69cf9rq2h2gkr5laxqddqvu6sc889gvxz7ku74vznr7fn54446eq9hlxw0"),
    (24, "TREZOR", 0, 80, 1, "bc1qq8eyu494r3vl25y2xkuzsrjk5486lpjr5ydpnvzsgnlsxtdxewvqkdfz48"),
    (24, "TREZOR", 0, 80, 1000, "bc1qk4s4f9pt5qy6wv5e4jxzlcaa2kw0qpftt7sq4zjkrtx60lemzssqjv2e62"),
    (24, "TREZOR", 0, 87, 0, "bc1qp7uh6kswhkf79wfvdp59t5dkcjl3avkezsxlhxa3zm60yh6crv8s7842d8"),
    (24, "TREZOR", 0, 87, 1, "bc1q8g7v7h0rhp2l2nscrwn4lyttwzvg8qaa92r0zwd4ntaqz7vrlxrqw7qtck"),
    (24, "TREZOR", 0, 87, 1000, "bc1qduqczsp692fg522utcnxequ5d6pp87879lhfgvy5eymgtypxazjsxdlf40"),
    (24, "TREZOR", 0, 88, 0, "bc1qre29evxukh5h3zvg4scqhnuhkxj3rt3p53nr3t50fyvw73ufklcscxvw7a"),
    (24, "TREZOR", 0, 88, 1, "bc1qlm22yqjwqtx4act8v4qy068hct9vmg5d6229uzpgzh5kv8thareqtukdd4"),
    (24, "TREZOR", 0, 88, 1000, "bc1qyue47vy5t0d0ztqm7cemvk0glndljpyu9h2nal33ac5532cd9e0sa3a9wc"),
    (24, "TREZOR", 0, 95, 0, "bc1qv5r42jsnnpel4r3c00xm8qzqrtc0qtlztum62epz66ph7kmq672sa3ves5"),
    (24, "TREZOR", 0, 95, 1, "bc1qzezrm2xgaazfepfcx76lwp22t3lrwj6p35ud28jjjsqze6cakmqq2w5zm5"),
    (24, "TREZOR", 0, 95, 1000, "bc1qpedsydccnm2vyx3r44l30nrzzuw8qkjl3z37lt9eluz0zdjzx4lsawu4ew"),
    (24, "TREZOR", 1, 64, 0, "bcrt1q0exqh2xmxpm6zxncxp4cpfdzvmfe5jlyfawl74sllhrp6y9ja2eq80uevq"),
    (24, "TREZOR", 1, 64, 1, "bcrt1qjcu2ulnpd8m5nmqsld03texamvulmvpxxh69s6fvvnk4wgkm5aeqarp4pa"),
    (24, "TREZOR", 1, 64, 1000, "bcrt1q9zdasafp92yhzm9wc42ty9kaznger8kmwmya7yez99l4akklakysel8p8l"),
    (24, "TREZOR", 1, 72, 0, "bcrt1qmkf8ajp7h9peq0kgjtz38l7zzfz0say6jm2s6dvrc84jhjrpsg5q5creld"),
    (24, "TREZOR", 1, 72, 1, "bcrt1q2hgv7dvwn7c9trxluv46pwzmrywjjcwzq0zlgtyep5u9kp0xjvlq378cx9"),
    (24, "TREZOR", 1, 72, 1000, "bcrt1q5nc0fl386hkmh6szpp33fga80r944nwwehhrjawh7r8lsevhjnpsdwdmj2"),
    (24, "TREZOR", 1, 80, 0, "bcrt1qkt04mnzx7taccazey4fadfqccwe53r3dqc6rwpn270u2epzsdksqun5e4v"),
    (24, "TREZOR", 1, 80, 1, "bcrt1q9zace7mrewlmxx0ywenpjr7j7p3lm2sem09pmz667jnhmgy50jxsfcle9p"),
    (24, "TREZOR", 1, 80, 1000, "bcrt1qex98r42h38j6rsmd9cepg07tn209pe9txqshxwd0avxwcpyzeyeqkfdrgv"),
    (24, "TREZOR", 1, 87, 0, "bcrt1qt6klvymjxlcpf5lxu4whm03z543yak67hrw5a085c6up2rxef9rs9sqhw0"),
    (24, "TREZOR", 1, 87, 1, "bcrt1qh9n2tvg7v2q9kmyew7cjrmqmuxmxft6ahz4ywj27zczfqvcv2fgsrsw2ec"),
    (24, "TREZOR", 1, 87, 1000, "bcrt1qxj4kgyzhr6mzz8w30hupayckpmuc6gjuw546jjukkqrr4k6c4xwsv4l2y0"),
    (24, "TREZOR", 1, 88, 0, "bcrt1qdf23w94c7vp04wruxwwv6ck899fdsta95vfmpazvz98c7jzyhx4s2ahhaw"),
    (24, "TREZOR", 1, 88, 1, "bcrt1q9cfugrdzwkla8589ezv8mtwxuppdu690g2qep5pks0z4nse0xlasc9ccjv"),
    (24, "TREZOR", 1, 88, 1000, "bcrt1q4ah23x0tnx9a4mhqzxfg9anhustdfu6ehnjvlmu65wqaguqvkjdqnh7qcl"),
    (24, "TREZOR", 1, 95, 0, "bcrt1qjq8vg8ywkvjlv8mjmxdgz2fpz0rgq8g7qzc76hxft0v3rr6esflqfcxy7x"),
    (24, "TREZOR", 1, 95, 1, "bcrt1qfvzf0dqc99jgxng09jf0ylyr2crwpr57v7yxl7p08hjrgx3mpwlqrtjn3x"),
    (24, "TREZOR", 1, 95, 1000, "bcrt1qkuezh0y6gfx6qsvkc5mgwa5gf70gu8kwr2xldzyuwmdynudlee4qe5hjkp"),
];

#[test]
fn addresses_are_pinned() {
    let roots = [
        (12, "", derive::Root::from_mnemonic(&derive::parse_mnemonic(W12).unwrap(), "").unwrap()),
        (24, "TREZOR", derive::Root::from_mnemonic(&derive::parse_mnemonic(W24).unwrap(), "TREZOR").unwrap()),
    ];
    for &(words, pass, coin, bits, index, want) in VECTORS {
        let root = &roots.iter().find(|(w, p, _)| *w == words && *p == pass).unwrap().2;
        let net = if coin == 0 { Network::Bitcoin } else { Network::Regtest };
        let got = root.lock(coin, lock::level(bits).unwrap(), index).unwrap().address(net).to_string();
        assert_eq!(got, want, "{words} words, passphrase {pass:?}, coin {coin}, level {bits}, index {index}");
    }
}

/// BIP 39's own test vector: the seed of these words with the passphrase TREZOR.
#[test]
fn bip39_seed_vector() {
    let m = derive::parse_mnemonic(W12).unwrap();
    assert_eq!(
        hex::encode(m.to_seed_normalized("TREZOR")),
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
    );
}

#[test]
fn every_derived_lock_meets_the_setup_rules() {
    // PinLock::new runs check_setup: windows apart, distinct commitments, 201 operations, standard size.
    let root = derive::Root::from_mnemonic(&derive::parse_mnemonic(W24).unwrap(), "").unwrap();
    for lv in lock::LEVELS {
        for index in 0..5 {
            let l = root.lock(1, lv, index).unwrap();
            assert_eq!(pqsb::script::count_ops(&l.script), 201);
        }
    }
}

#[test]
fn passphrase_network_level_and_index_all_separate_vaults() {
    let m = derive::parse_mnemonic(W12).unwrap();
    let a = derive::Root::from_mnemonic(&m, "").unwrap();
    let b = derive::Root::from_mnemonic(&m, "x").unwrap();
    let lv = lock::level(80).unwrap();
    let base = a.lock(0, lv, 0).unwrap().script;
    assert_ne!(base, b.lock(0, lv, 0).unwrap().script, "passphrase");
    assert_ne!(base, a.lock(1, lv, 0).unwrap().script, "coin");
    assert_ne!(base, a.lock(0, lv, 1).unwrap().script, "index");
    assert_ne!(base, a.lock(0, lock::level(88).unwrap(), 0).unwrap().script, "level");
}

#[test]
fn mnemonic_rules() {
    assert!(derive::parse_mnemonic(W12).is_ok());
    assert!(derive::parse_mnemonic(&format!("  {}  ", W12.replace(' ', "   "))).is_ok(), "extra spaces are fine");
    assert!(derive::parse_mnemonic(&W12.replace("about", "abandon")).is_err(), "bad checksum");
    assert!(derive::parse_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon").is_err());
    // 15, 18 and 21 words are valid BIP 39 but not offered.
    let w15 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon address";
    assert!(bip39::Mnemonic::parse(w15).is_ok(), "a valid 15-word phrase");
    assert!(derive::parse_mnemonic(w15).is_err());
    for n in [12, 24] {
        let m = derive::new_mnemonic(n).unwrap();
        assert_eq!(derive::parse_mnemonic(&m.to_string()).unwrap().word_count(), n);
    }
}
