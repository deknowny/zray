use zray::Result;
use zray::transport::reality::ShortId;

fn main() -> Result<()> {
    let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e")?;

    println!("short id hex: {}", short_id.to_hex());
    println!("raw bytes:    {:?}", short_id.as_bytes());
    println!("server key:   {:?}", short_id.padded_bytes());

    Ok(())
}
