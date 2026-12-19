# Cornwall

Cornwall is a portable network monitor for Windows and macOS.
You run one executable. You do not install anything.

Status: early development (v0.1 in progress).

## Requirements

You need these tools to build Cornwall:

- Rust (stable). Install it from https://rustup.rs.
- Node.js 20 or later, with npm.
- Windows: Microsoft Edge WebView2. Windows 10 and 11 include it.
- Windows: the Visual Studio C++ Build Tools ("Desktop development with C++").
- macOS: the Xcode Command Line Tools. Run `xcode-select --install`.

## Build

1. Open a terminal in the project folder.
2. Install the JavaScript packages:

   ```
   npm install
   ```

   This command also installs the packages in `ui/`.

3. Build the portable executable:

   ```
   npm run build:portable
   ```

4. Find the executable in `target/release/`.
   - Windows: `Cornwall.exe`
   - macOS: `Cornwall`

The build does not make an installer.

## Run

To run Cornwall in development mode, use this command:

```
npm run dev
```

The command starts the UI dev server and opens the app window.

To run a release build, start the executable from `target/release/`.
You can copy the executable to a USB stick and run it from there.

## Check the code

Use these commands before you commit:

```
cargo fmt --all --check
cargo clippy --workspace -- -D warnings
cargo test -p cornwall-core
npm --prefix ui run build
```

## Project layout

| Folder | Contents |
|---|---|
| `crates/cornwall-core/` | The engine. It has no Tauri dependency. |
| `src-tauri/` | The Tauri 2 desktop app. |
| `ui/` | The React and TypeScript user interface. |
| `scripts/` | Helper scripts. `gen-icons.mjs` makes the placeholder icons. |

To make the icons again, run `npm run icons`.

## License

Cornwall is licensed under the Apache License, Version 2.0.
Read the [LICENSE](LICENSE) file for the full text.
