# pp-tui

Minimal, fast pure-Rust terminal client (`pp`, built with `ratatui`) for **0xbow Privacy Pools v1** on Ethereum Mainnet.

## Features

- **Zero-scan launches:** Notes (deposits + partial withdrawal change notes) persist in encrypted `vault.enc` (**Argon2id + XChaCha20-Poly1305**).
- **One-time seed recovery:** Import a BIP-39 mnemonic and scan all mainnet pools once with adaptive single-pass multi-topic `eth_getLogs` chunking and resumable SQLite checkpoints.
- **Zero per-note RPC leaks:** Never queries `nullifierHashes`, `usedPrecommitments`, or `depositors` over RPC. Note matching, spent detection, and ASP inclusion checks run 100% locally.
- **Native multi-core Groth16 prover:** Embeds SHA-256-pinned `withdraw.zkey`, `withdraw.vkey`, and `withdraw.wasm` via `ark-circom` + `ark-groth16` for sub-second proofs and local verification.
- **Embedded isolated Deposit EOA (`m/44'/60'/2'/0/0`):** Fund one isolated address derived from your seedphrase to `approve` (including USDT reset-to-zero) and `deposit` directly without browser wallets.
- **Persistent note hiding:** Hide small/dust notes (`[h]`) inside `vault.enc` without touching them on-chain, and reveal them anytime with `[H]`.
- **Local ASP verification & optional Tor/SOCKS5:** Fetches the latest IPFS CID from `Entrypoint`, verifies `LeanIMT(labels).root == Entrypoint.latestRoot()`, and supports an optional SOCKS5 proxy for RPC, relayer & IPFS traffic.

## Install & Run

Requires Rust `>= 1.87`. For the initial recovery scan, a log-capable mainnet RPC (Alchemy, Infura, QuickNode, or your own node) works best; public RPCs may rate-limit long `eth_getLogs` ranges.

```bash
# Install `pp` into ~/.cargo/bin
cargo install --path .
pp
```

> **macOS `/usr/bin/pp` collision:** macOS includes a Perl script at `/usr/bin/pp`, and `/etc/zprofile` (`path_helper`) often places `/usr/bin` before `~/.cargo/bin`. To shadow it with `pp`, prepend `~/.cargo/bin` in `~/.zshrc` (not `~/.zshenv`) and refresh your shell hash table:
>
> ```zsh
> echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc
> source ~/.zshrc && hash -r
> ```
>
> Alternatively, symlink `~/.cargo/bin/pp` into a directory already ahead of `/usr/bin` (e.g. `/usr/local/bin/pp` or `/opt/homebrew/bin/pp`).

Or build from source:

```bash
cargo build --release
./target/release/pp
```

Custom storage directory for `vault.enc` and `chain_cache.sqlite`:

```bash
pp --data-dir /path/to/data
```

## Keybindings

- **Vault (`1`):** `j`/`k` select note · `Enter` note details · `d` deposit · `w` withdraw selected note · `h` hide/unhide note · `H` toggle hidden notes · `s` toggle spent notes · `c` copy Deposit EOA / Tx · `b` refresh EOA balances · `a` verify ASP · `Tab`/`2` settings · `l` lock · `q` quit
- **Deposit modal:** `Left`/`Right` switch pool · `Ctrl+M` max EOA balance · `Ctrl+B` refresh balances · `Enter` confirm · `Esc` cancel
- **Withdraw modal:** `Tab`/`Up`/`Down` switch field · `Ctrl+F` full note · `Ctrl+Q` fetch quote · `Left`/`Right` cycle relayer · `Space` toggle `extraGas` (ERC-20) · `Enter` quote / confirm · `Esc` cancel
- **Settings (`2`):** `j`/`k` select · `Enter` edit (`RPC URL`, optional `Withdraw RPC`, etc.) · `Left`/`Right` cycle relayer · `d` remove relayer · `x` export/copy Deposit EOA private key · `r` rescan chain · `l` lock · `1`/`Esc` vault

## Supported Mainnet Pools

Entrypoint: `0x6818809EefCe719E480a7526D76bD3e561526b46`

| Symbol | Pool Address | Asset |
| ------ | ------------------------------------------ | ------------------------------------------ |
| ETH | `0xF241d57C6DebAe225c0F2e6eA1529373C9A9C9fB` | Native ETH |
| USDC | `0xb419c2867aB3CBc78921660cB95150d95A94ce86` | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` |
| USDT | `0xe859C0bD25f260BaEE534Fb52e307D3b64D24572` | `0xdAC17F958D2ee523a2206206994597C13D831ec7` |
| wstETH | `0x1A604E9DFa0EFDC7FFda378AF16Cb81243b61633` | `0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0` |
| fxUSD | `0xD14F4B36E1D1D98c218db782c49149876042BC56` | `0x085780639CC2cACd35E474e71f4d000e2405d8f6` |
| BOLD | `0xb4b5Fd38Fd4788071d7287e3cB52948e0d10b23E` | `0x6440f144b7e50D6a8439336510312d2F54beB01D` |

## Security & Key Isolation

Privacy Pools v1 safe keys derive from your BIP-39 mnemonic at:

- `m/44'/60'/0'/0/0` → `masterNullifier`
- `m/44'/60'/1'/0/0` → `masterSecret`
- `m/44'/60'/2'/0/0` → **Embedded Deposit EOA** (hardened isolation)

**Never paste your Privacy Pools mnemonic into MetaMask/Rabby/browser wallets** (standard wallets expose `m/44'/60'/0'/0/0`). Use **Export Deposit EOA Key (`[x]`)** in Settings if you ever want to sweep `m/44'/60'/2'/0/0`. Withdrawals to your own embedded Deposit EOA are blocked in-app.

## Circuit Artifacts & Verification

Circuit files in [`circuits/`](circuits/) are sourced from [`0xbow-io/privacy-pools-core`](https://github.com/0xbow-io/privacy-pools-core) (Apache-2.0) and verified at prover initialization against pinned SHA-256 digests in [`src/prover/mod.rs`](src/prover/mod.rs):

| File | SHA-256 |
| ----------------------- | ------------------------------------------------------------------ |
| `circuits/withdraw.zkey` | `2a893b42174c813566e5c40c715a8b90cd49fc4ecf384e3a6024158c3d6de677` |
| `circuits/withdraw.vkey` | `666bd0983b20c1611543b04f7712e067fbe8cad69f07ada8a310837ff398d21e` |
| `circuits/withdraw.wasm` | `36cda22791def3d520a55c0fc808369cd5849532a75fab65686e666ed3d55c10` |

Verify locally:

```bash
shasum -a 256 circuits/withdraw.*
```

## License & Disclaimer

Licensed under [Apache-2.0](LICENSE). Experimental, unaudited software — use at your own risk.
