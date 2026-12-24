
/// A measurement: how often a path without a pause is started afresh.
#[test]
#[ignore = "a measurement"]
fn false_starts() {
    let threads: Vec<_> = (0..3).map(|place| std::thread::spawn(move || {
        let (name, new) = controllers(true)[place].clone();
        for (path, len) in [
            ((300, 300, 50), 100_000), ((300, 300, 200), 30_000),
            ((1000, 1000, 10), 300_000), ((1000, 1000, 50), 100_000), ((1000, 1000, 200), 30_000),
            ((2000, 2000, 50), 100_000), ((2000, 2000, 200), 30_000),
        ] {
            let mut counts = [0_u32; 6];
            let mut dead = 0;
            for seed in 1000..1200 {
                match way(seed, &new, path, len) {
                    Some(result) => counts[usize::try_from(result.2.0).unwrap().min(5)] += 1,
                    None => dead += 1,
                }
            }
            tell(&format!("STARTS {name} {path:?}: runs with 0, 1, 2, 3, 4, 5+ starts {counts:?}, dead {dead}"));
        }
    })).collect();
    for thread in threads { thread.join().unwrap(); }
}
