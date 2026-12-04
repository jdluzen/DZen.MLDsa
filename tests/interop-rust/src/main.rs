use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature};
use serde_json::{json, Value};
use std::io::{self, Read};

fn run<P: MlDsaParams>(v: &Value) -> Value {
    let read = |key: &str| hex::decode(v[key].as_str().unwrap()).unwrap();
    let seed = read("seed");
    let message = read("message");
    let context = read("context");
    let csharp_signature = read("signature");
    let key = ExpandedSigningKey::<P>::from_seed(&Seed::try_from(seed.as_slice()).unwrap());
    let public = key.verifying_key();
    let signature = Signature::<P>::try_from(csharp_signature.as_slice()).unwrap();
    let verified = public.verify_with_context(&message, &context, &signature);
    let rust_signature = key.sign_deterministic(&message, &context).unwrap();
    json!({
        "publicKey": hex::encode(public.encode()),
        "signature": hex::encode(rust_signature.encode()),
        "verified": verified
    })
}

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let v: Value = serde_json::from_str(&input).unwrap();
    let result = match v["set"].as_str().unwrap() {
        "44" => run::<MlDsa44>(&v),
        "65" => run::<MlDsa65>(&v),
        "87" => run::<MlDsa87>(&v),
        _ => panic!("invalid parameter set"),
    };
    println!("{result}");
}
