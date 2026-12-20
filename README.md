# Cornwall

Cornwall is a portable network monitor for Windows, macOS and Linux.
You run one executable. You do not install anything.

![The Cornwall Dashboard: download and upload speed, a graph of the last 5 minutes and the traffic of each app](docs/screenshots/dashboard.png)

![The Cornwall Connections tab: the open connections of each app, with protocol, addresses and state](docs/screenshots/connections.png)

*Note: In these screenshots, app names and network addresses are blurred to protect private data.*

Cornwall shows:

- The current download and upload speed, with a graph of the last 5 minutes.
- The network traffic of each app.
- The open network connections.
- The devices on your home network.
- Your data use in the current month, compared to your data cap.
- Alerts for a new device, a new app and your data cap.

On Windows, Cornwall can also block the network traffic of an app and limit the upload speed of an app.

Cornwall does not send your data to the internet.
The LAN scan is the only time that Cornwall sends data on its own.
The LAN scan starts only when you click a scan button.
If you turn on host names in Settings, Cornwall also sends remote addresses to your DNS server.

## Features per operating system

| Feature | Windows | macOS | Linux |
|---|---|---|---|
| Total download and upload speed | Yes | Yes | Yes |
| Traffic per app | Yes, as administrator | Yes | TCP only (see [Linux](#first-run-on-linux)) |
| Open connections | Yes | Yes | Yes |
| LAN devices (quick scan and deep scan) | Yes | Yes | Yes |
| Data plan and data cap warning | Yes | Yes | Yes |
| Alerts (new device, new app, data plan) | Yes | Yes | Yes |
| Host names and places of connections (optional) | Yes | Yes | Yes |
| Maker of each LAN device (optional) | Yes | Yes | Yes |
| Block an app | Yes, as administrator | No | No |
| Upload speed limit per app | Yes, as administrator | No | No |
| Download speed limit per app | No | No | No |
| Tray icon (menu bar on macOS) | Yes | Yes | Yes, if the desktop shows tray icons |

On macOS and Linux, Cornwall only monitors.
On Linux, blocking and speed limits need root rights and firewall rules for each app. A later version can add them.
To block an app on macOS, a program needs a signed network extension.
A network extension must be installed in `/Applications`.
Thus, a portable app cannot block apps on macOS.

## Download

1. Go to the [Releases](https://github.com/sekacorn/cornwall/releases) page.
2. Download the file for your computer:
   - Windows (64-bit Intel or AMD): `Cornwall-windows-x64.exe`
   - macOS (Apple silicon or Intel): `Cornwall-macos-universal.zip`
   - Linux (64-bit Intel or AMD): `Cornwall-linux-x64.AppImage`.
     The file `Cornwall-linux-x64` is the same program without its libraries (see [First run on Linux](#first-run-on-linux)).
3. Optional: make sure that the file is correct.
   Compare its SHA-256 checksum with the value in `SHA256SUMS.txt`.
   - Windows (PowerShell): `Get-FileHash .\Cornwall-windows-x64.exe`
   - macOS (Terminal): `shasum -a 256 Cornwall-macos-universal.zip`
   - Linux (terminal): `sha256sum Cornwall-linux-x64.AppImage`

   The two values must be the same.
   If they are not the same, do not run the file.

You can put Cornwall in any folder, for example on a USB stick.

### Install with Homebrew (macOS and Linux)

You can also install Cornwall with [Homebrew](https://brew.sh):

```
brew install sekacorn/tap/cornwall
```

Then start Cornwall with the command `Cornwall`.
Homebrew downloads the file without the quarantine mark, so you do not need the `xattr` step on macOS.
To update Cornwall, run `brew upgrade cornwall`.
On Linux, Homebrew installs the plain binary. It needs the WebKitGTK 4.1 library of your system (see [First run on Linux](#first-run-on-linux)).

## First run on Windows

1. Double-click `Cornwall-windows-x64.exe`.
2. Windows SmartScreen can show the message "Windows protected your PC".
   This occurs because the file has no code signature.
   To continue, click **More info**, then click **Run anyway**.
3. Cornwall opens without administrator rights.
   It shows the total speed, the connections, the devices and the data plan.

Traffic per app and app blocking need administrator rights.
To get these features, do one of these steps:

- In Cornwall, click **Restart as administrator**. Then click **Yes** in the Windows prompt.
- Right-click the executable and click **Run as administrator**.

Windows needs Microsoft Edge WebView2.
Windows 10 and Windows 11 include it.

## First run on macOS

1. Double-click `Cornwall-macos-universal.zip`. macOS extracts the file `Cornwall`.
2. macOS adds a "quarantine" mark to files that you download.
   Gatekeeper does not open a quarantined file that has no Apple signature.
   To remove the mark, open Terminal in the folder of the file and run this command:

   ```
   xattr -d com.apple.quarantine Cornwall
   ```

3. Start Cornwall from Terminal:

   ```
   ./Cornwall
   ```

   You can also double-click `Cornwall` in Finder.
   Finder then opens a Terminal window that stays open while Cornwall runs.

4. If you close that Terminal window, macOS stops Cornwall.
   `./Cornwall &` does not prevent this.
   To close Terminal and keep Cornwall in the menu bar, start Cornwall with this command:

   ```
   nohup ./Cornwall > /dev/null 2>&1 &
   ```

   Then close the Terminal window.
   To stop Cornwall, click its menu bar icon and click **Quit**.

Cornwall does not need administrator rights on macOS.

### How Cornwall reads traffic per app on macOS

Cornwall runs the macOS tool `/usr/bin/nettop` once and reads its output:

```
nettop -P -L 0 -x -s 1 -J bytes_in,bytes_out
```

`nettop` is part of macOS.
It gives the bytes that each process received and sent, every second.
It does not need administrator rights.
Cornwall does not capture packets and does not read the content of your traffic.
The list of open connections comes from the socket tables of the system, without `lsof`.

### Why macOS gets a single file and not an `.app` folder

The macOS download contains one executable file, not a `Cornwall.app` folder.
The build makes no bundles: it does not make an installer, a `.dmg` or an `.app` folder.
The single file runs from any folder, also from a USB stick, without installation.
It keeps its data next to itself, the same as on Windows.

## First run on Linux

1. Open a terminal in the folder of the file.
2. Make the file executable:

   ```
   chmod +x Cornwall-linux-x64.AppImage
   ```

3. Start Cornwall:

   ```
   ./Cornwall-linux-x64.AppImage
   ```

   You can also double-click the file in your file manager.

An AppImage is one file that contains Cornwall and the libraries that it needs.
You do not install it.
If the AppImage does not start and the message is about FUSE, start it with this command:

```
./Cornwall-linux-x64.AppImage --appimage-extract-and-run
```

The file `Cornwall-linux-x64` is smaller, but it uses the WebKitGTK 4.1 library of your system.
Ubuntu 22.04 and later, Fedora and most GNOME desktops have this library.
On other systems, install the package `libwebkit2gtk-4.1-0` (Debian and Ubuntu) or `webkit2gtk4.1` (Fedora).

Cornwall does not need root rights on Linux.
Do not start Cornwall with `sudo`, because the window then runs as root.

### How Cornwall reads traffic per app on Linux

Every second, Cornwall asks the Linux kernel for the list of TCP connections (the `sock_diag` interface, which the tool `ss` also uses).
For each connection, the kernel gives the bytes received and the bytes sent.
Cornwall finds the program of each connection in `/proc`.
Cornwall does not capture packets and does not read the content of your traffic.

This method has limits:

- Cornwall counts only TCP traffic per app. UDP traffic shows only in the total speed. Browsers send some traffic over UDP (QUIC), and calls and games use UDP.
- A connection that opens and closes within one second can be missed.
- Without root rights, Cornwall sees only your own programs. The traffic of system services and of other users shows only in the total speed.

The tray icon needs the library `libayatana-appindicator3`. The AppImage contains it.
GNOME shows tray icons only with an extension, for example "AppIndicator and KStatusNotifierItem Support".
Without a tray icon, Cornwall stops when you close its window.

## Use Cornwall

- **Dashboard**: the current speeds, the graph of the last 5 minutes and the traffic of each app.
  Click a column title to sort the table.
- **Connections**: the open network connections. Type in the filter box to find an app, an address, a name, a place or a port.
- **Devices**: click **Quick scan** to list the devices that your computer knows.
  Click **Deep scan** to also contact each address on your home network.
  Click a name to rename a device.
  The **Maker** column shows who made the network adapter, if you add the IEEE list (see [Device makers](#device-makers)).
  Scan only networks that you own or that you have permission to scan.
- **Data Plan**: enter your data cap in GB, the day when your cycle starts and the warning level.
  The bar becomes amber at the warning level and red at 100 %.
- **Block & Limit** (Windows only): select **Permanent**, **15 min** or **1 h**, then click **Block** next to an app.
  Click **Unblock** to remove a block.
  Cornwall removes a temporary block when its time ends.
  To do this, Cornwall must run as administrator.
  If Cornwall is closed, or runs without administrator rights, when the time ends, the block stays.
  Cornwall then removes the block in the first minute after it starts again as administrator.
  To limit the upload speed of an app, select a value in **Upload limit**, then click **Limit upload** next to the app.
  Click **Remove limit** to remove a limit.
- **Settings**: turn each alert on or off. Turn on host names and places for the Connections tab. Add the IEEE list for the **Maker** column of the Devices tab.

### Upload limits

Cornwall uses the QoS policies of Windows to limit the upload speed of an app.
It does not use a driver.
Windows cannot limit the download speed of an app without a driver, so Cornwall does not do that.

Windows removes the limits when it restarts.
Cornwall keeps the list of limits and turns them on again when it starts as administrator.
If Cornwall does not run as administrator after a restart, the apps have no limits.

### Host names and places

The Connections tab can show the host name and the place of each remote address.
Both are off at the first start.
Cornwall does not look up addresses on your local network.

- **Host names**: in **Settings**, select **Show host names (reverse DNS)**.
  Cornwall then sends each remote address to the DNS server of your computer.
  Thus, your DNS server sees these addresses.
- **Places**: Cornwall needs a GeoIP database in MaxMind DB format (`.mmdb`).
  Cornwall does not download this file. Get a free country or city database, for example:
  - GeoLite2 Country or GeoLite2 City from MaxMind (free account needed).
  - IP to Country Lite or IP to City Lite from DB-IP (no account needed, license CC BY 4.0).

  Unpack the file if it ends in `.gz`.
  In **Settings**, click **Choose file…** and select the `.mmdb` file.
  Cornwall copies the file into its data folder as `geoip.mmdb`. Thus, the file moves with the data folder.
  Cornwall reads the file on your computer only.
  To stop showing places, click **Remove**.
  If you use a DB-IP file, Settings shows the credit that its license requires.
  Download a new file every month, because addresses move between networks.

### Device makers

The Devices tab can show the maker of each device, for example "Apple, Inc.".
The first part of a MAC address tells who made the network adapter.
The IEEE Registration Authority publishes the list of these prefixes.
Cornwall does not include this list and does not download it.

1. In a web browser, open the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/) page.
2. Download `oui.csv` (MA-L). This file has most makers.
3. Optional: download `mam.csv` (MA-M) and `oui36.csv` (MA-S). These files have smaller makers.
4. In Cornwall, open **Settings**.
5. Under **Device makers**, click **Choose files…** and select the files. You can select more than one file.

Cornwall keeps only the prefixes and the names, in the file `vendors.tsv` in its data folder.
You can then delete the downloaded files.
To add a newer list, click **Add or update files…**. New entries replace old entries.
To stop showing makers, click **Remove**.

A device with a private (random) MAC address has no maker, because the device made up the address.

### Alerts

Cornwall shows alerts as system notifications. All alerts are on at the first start.

- **New device**: every 5 minutes, Cornwall reads the list of devices that your computer knows.
  This sends nothing on the network.
  The first check only learns the devices that are already on your network.
- **New app**: an app uses the network for the first time.
  On a new data folder, Cornwall learns your apps for 10 minutes before it shows these alerts.
- **Data plan**: one alert at your warning level and one alert at your data cap, in each cycle.
  When you change the data plan, these alerts can occur again.

To prevent too many alerts, Cornwall shows at most one alert of each type in 5 minutes.
It shows at most 6 alerts for new devices and new apps in one hour.
Cornwall puts the events of that time into the next alert.
The data plan alerts do not wait for the hourly limit.

When you close the window, Cornwall continues to run in the tray.
To stop Cornwall, right-click the tray icon and click **Quit**.

## Where Cornwall keeps its data

Cornwall keeps its data in the folder `cornwall-data`, next to the executable.
Thus, the data moves with the executable, for example on a USB stick.

If Cornwall cannot write to that folder, it uses the data folder of the operating system:

- Windows: `%APPDATA%\io.github.sekacorn.cornwall`
- macOS: `~/Library/Application Support/io.github.sekacorn.cornwall`
- Linux: `~/.local/share/io.github.sekacorn.cornwall`

If you installed Cornwall with Homebrew or winget, Cornwall always uses the data folder of the operating system.
The package manager replaces the program folder when it updates Cornwall. Thus, the data does not go there.

The data folder contains one SQLite database, `cornwall.db`.
Cornwall keeps the traffic history for 90 days.

## Delete all data

1. On Windows, unblock all apps first. Open the **Block & Limit** tab and click **Unblock** for each app.
   If you do not do this step, the firewall rules stay after you delete the data.
   Also click **Remove limit** for each app, or restart Windows. A restart removes all upload limits.
2. Stop Cornwall: right-click the tray icon and click **Quit**.
3. Delete the folder `cornwall-data` next to the executable.
4. Delete the operating system data folder if it exists (see the list above).
5. Delete the executable.

If firewall rules stay after you delete the data, remove them manually:

1. Press **Windows + R**, type `wf.msc` and press **Enter**.
2. In **Outbound Rules** and in **Inbound Rules**, delete each rule whose name starts with `Cornwall block:`.
   This includes the rules of temporary blocks (15 min and 1 h).
   Windows does not remove these rules by itself. Only Cornwall removes them, while it runs as administrator.

## Build from source

You need these tools:

- Rust (stable). Install it from https://rustup.rs.
- Node.js 20 or later, with npm.
- Windows: the Visual Studio C++ Build Tools ("Desktop development with C++").
- macOS: the Xcode Command Line Tools. Run `xcode-select --install`.
- Linux (Debian and Ubuntu): run this command:

  ```
  sudo apt install build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev
  ```

To build:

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
   - Linux: `Cornwall`

To make the Linux AppImage, use this command:

```
npm run build:appimage
```

Find the AppImage in `target/release/bundle/appimage/`.

To make a macOS executable for Apple silicon and Intel, use this command:

```
rustup target add aarch64-apple-darwin x86_64-apple-darwin
npm run build:portable -- --target universal-apple-darwin
```

To run Cornwall in development mode, use this command:

```
npm run dev
```

### Check the code

Use these commands before you commit:

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p cornwall-core
npm --prefix ui run build
```

### Make a release

1. Set the same version in `src-tauri/tauri.conf.json` and in `Cargo.toml`.
2. Commit and push the change.
3. Push a tag with the version, for example:

   ```
   git tag v0.1.0
   git push origin v0.1.0
   ```

The `Release` workflow builds the executables for Windows, macOS and Linux.
To build them without a release, start the `Release` workflow by hand on GitHub (**Actions**, **Release**, **Run workflow**).
A run by hand publishes nothing. The files stay as workflow artifacts.

After the release, the workflow also updates the package managers:

- **Homebrew**: it writes the new version and checksums into `Formula/cornwall.rb` in [sekacorn/homebrew-tap](https://github.com/sekacorn/homebrew-tap).
  The formula comes from `packaging/homebrew/cornwall.rb.in`. Change that file, not the formula in the tap.
- **winget**: it opens a pull request at `microsoft/winget-pkgs` for the new version.
  A Microsoft moderator must approve it.

Each step needs a token, saved as a repository secret (**Settings**, **Secrets and variables**, **Actions**).
If a secret is not set, the workflow skips that step and shows a note.

| Secret | Token type | Access |
|---|---|---|
| `HOMEBREW_TAP_TOKEN` | Fine-grained personal access token | Repository `sekacorn/homebrew-tap` only, **Contents: Read and write** |
| `WINGET_TOKEN` | Classic personal access token | Scope **public_repo** |

The winget step also needs the fork `sekacorn/winget-pkgs`, and the package must already be in winget.
Give each token an expiry date. Make a new token before the old one expires.
It then publishes them with `SHA256SUMS.txt` on the Releases page.
The workflow stops if the tag and the version in `tauri.conf.json` are not the same.

### Project layout

| Folder | Contents |
|---|---|
| `crates/cornwall-core/` | The engine. It has no Tauri dependency. |
| `src-tauri/` | The Tauri 2 desktop app. |
| `ui/` | The React and TypeScript user interface. |
| `scripts/` | Helper scripts. `gen-icons.mjs` makes the placeholder icons. |
| `packaging/` | The Homebrew formula template that the release workflow uses. |

To make the icons again, run `npm run icons`.

## License

Cornwall is licensed under the Apache License, Version 2.0.
Read the [LICENSE](LICENSE) file for the full text.
