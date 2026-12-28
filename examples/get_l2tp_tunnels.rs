// SPDX-License-Identifier: MIT

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("debug"),
    )
    .init();

    let (connection, handle, _) = nl_l2tp::new_connection().unwrap();
    tokio::spawn(connection);

    for tunnel in handle.dump_tunnels().await.unwrap() {
        println!("{tunnel:?}");
    }
}
