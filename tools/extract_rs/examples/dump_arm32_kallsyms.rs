use ghostlock_extract::kallsyms_finder;
use std::path::Path;

fn main() {
    let mut args = std::env::args().skip(1);
    let image = args.next().expect("usage: dump_arm32_kallsyms <Image> [output]");
    let output = args.next().unwrap_or_else(|| "/tmp/android-arm32-kallsyms.txt".into());
    let raw = std::fs::read(&image).expect("read ARM32 Image");
    let ks = kallsyms_finder::recover_arm32(&raw, None).expect("recover ARM32 kallsyms");

    let mut text = String::new();
    for (name, values) in &ks.symbols {
        let kind = ks
            .types
            .get(name)
            .and_then(|kinds| kinds.iter().next())
            .copied()
            .unwrap_or('?');
        for value in values {
            text.push_str(&format!("{value:016x} {kind} {name}\n"));
        }
    }
    std::fs::write(Path::new(&output), text).expect("write kallsyms dump");
    eprintln!("symbols={} dump={output}", ks.symbols.len());
    for name in [
        "_text",
        "_stext",
        "_end",
        "remove_waiter",
        "rt_mutex_adjust_prio_chain",
        "init_task",
        "init_cred",
        "selinux_state",
        "futex_wait_requeue_pi",
        "core_sys_select",
        "ip_mc_source",
        "tcp_zerocopy_receive",
    ] {
        if let Some(values) = ks.symbols.get(name) {
            for value in values {
                println!("{value:016x} {name}");
            }
        }
    }
}
