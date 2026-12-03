# Bitcoin RPC Proxy

Finer-grained permission management for bitcoind.

## About

This is a proxy made specifically for `bitcoind` to allow finer-grained control of permissions. It enables you to specify several users and for each user the list of RPC calls they are allowed to make and optionally the name of the wallet they will operate on. When run against a prunded node, the proxy will perform on-demand block fetching and verification, enabling features of a non-pruned node while still using a pruned node.

### Fine-grained permission management

This is useful because `bitcoind` allows every application with password to make possibly harmful calls like stopping the daemon or spending from wallet (if enabled). If you have several applications, you can provide the less trusted ones a different password and permissions than the others using this project.

There's another interesting advantage: since this is written in Rust, it might serve as a filter for **some** malformed requests which might be exploits. But I don't recommend relying on it!

### Overriding wallet

For each user you can set a specific wallet name to be used by setting `override_wallet = "wallet_name_here"`.
When this is set the wallet sent in request is ignored and the specified wallet is used instead. Aside from obvious security benefits this can help workaround applications that are incapable of accessing specific wallet (e.g. btc-rpc-explorer at the time of writing).

### On-demand block fetching

By connecting to your pruned Bitcoin node through Bitcoin Proxy, your node will now behave as though it is not pruned. If a user or application requires a block that is not retained by your pruned node, Bitcoin Proxy will dynamically fetch the block over the P2P network, then verify its hash against your node to ensure validity.

This means that you can run multiple services against your _pruned_ Bitcoin node — such as Lightning and BTCPay — without them fighting for control over the pruning. Both are happy because both believe they are dealing with an _unpruned_ node.

A tradeoff to the proxy is speed and bandwidth. Every time the proxy needs to fetch a block not retained by your pruned node, it must reach out over the P2P network, consuming both Internet bandwidth and time.

Fetching is a per-user permission. Set `fetch_blocks = true` on a `[user.*]`, or turn on the global `default_fetch_blocks` switch to grant it to every user that does not say otherwise — including the users derived from `passthrough_rpcauth` and `passthrough_rpccookie`, which carry no setting of their own and so are governed entirely by that switch.

Two options tune what a fetch costs:

* `max_peer_concurrency` caps how many peers are asked for the same block at once. The first valid answer wins, so leaving it unset asks _every_ eligible peer and pulls the block several times over.
* `max_peer_age` is how many seconds a peer list is reused before `getpeerinfo` is called for a fresh one (300 by default).

Only peers advertising `NETWORK` and `WITNESS` are asked, since a fetched block is served with its witness data and checked against the witness commitment in its own coinbase. On regtest, verifying a pruned BLAKE2b block also requires upstream RPC access to `getdeploymentinfo`: regtest can change the relative activation heights of BLAKE2b and SegWit.

The same fetch answers `getrawtransaction` when a blockhash is given, which is what an Electrum server needs to serve a verbose transaction lookup against a pruned node.

A block fetched from a peer is kept in memory so the next request for it does not go back to the network. Only peer-fetched blocks are cached, since anything bitcoind still holds is cheap to ask for again. `block_cache_size_mib` bounds it, 64 by default, and 0 turns it off. The bound matters: an unbounded cache would give back the disk saving that motivates running pruned in the first place.

Peers are reached over clearnet, or through `tor_proxy` for `.onion` addresses. Reaching `.b32.i2p` peers additionally needs `i2p_proxy` pointed at an I2P SOCKSv5 proxy (i2pd's `socksproxy`, for instance); without one those peers cannot be used, as Tor cannot resolve them.

Which network the peers speak is not configured. The p2p magic bytes and the default peer port are taken from bitcoind's own `getblockchaininfo` the first time a block has to be fetched, and cached for the life of the process — a node cannot change chain without a restart, and the proxy restarts with it. `main`, `test`, `testnet4`, `signet` and `regtest` are all understood, and a signet's magic is computed from the challenge that node reports, so custom signets work too.

## Usage

For security and performance reasons this application is written in Rust. Thus, you need a recent Rust compiler to compile it.

You need to configure the proxy using config files. You can specify their paths using `--conf /path/to/file.toml` or `--conf-dir /path/to/config/dir`. **Make sure to set their permissions to `600` before you write the passwords to them!** If `--conf-dir` is used, all files in that directory will be loaded and merged. You can use `--conf` multiple times. This is useful to organize your configuration (e.g. put sensitive information into a separate file).

An example configuration file is provided in this repository, hopefuly it's understandable. After configuring, you only need to run the compiled binary (e.g. using `cargo run --release -- --conf btc_rpc_proxy.toml`)

A man page can be generated using [`cfg_me`](https://crates.io/crates/cfg_me) and `--help` option is provided.

### Systemd integration

Using socket activation enables you to delay the start of `btc-rpc-proxy` until it's actually needed or start it in parallel with its clients leading to faster boot times.

Systemd socket activation is configured using `bind_systemd_socket_name` option.
Setting it to a valid socket name will cause `btc-rpc-proxy` to use systemd socket activation using the socket with the specified socket name.

This feature is only available for Linux and only if the `systemd` feature is enabled. (Enabled by default.)
Disabling it can decrease compile time and binary size but please keep it enabled if you intend to distribute the binary so that the users can benefit from it.
Especially in case of packaged software.

## Limitations

* It uses `serde_json`, which allocates during deserialization (`Value`). Expect a bit lower performance than without proxy.
* `getblock` is intercepted at verbosity 0 and 1. Verbosity 2 is forwarded to your node, so it still fails for a pruned block — and could not be answered faithfully anyway, since the per-input `fee` fields need undo data a pruned node no longer has.
* `getrawtransaction` is intercepted only when a blockhash is given. Without one Core needs `txindex` and the proxy has no txid index to substitute for it; verbosity 2 needs the same undo data as above. Both are forwarded.
* Logging can't be configured yet.
* No support for changing UID.
* No support for Unix sockets.
* Redirect instead of blocking might be a useful feaure, which is now lacking.

License
-------

MITNFA
