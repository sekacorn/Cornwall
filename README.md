# Cornwall

Cornwall is a portable network monitor for Windows, macOS and Linux.
You run one executable. You do not have to install anything.

![The Cornwall Dashboard: download and upload speed, a graph of the last 5 minutes and the traffic of each app](docs/screenshots/dashboard.png)

![The Cornwall Connections tab: the open connections of each app, with protocol, addresses and state](docs/screenshots/connections.png)

*Note: In these screenshots, app names and network addresses are blurred to protect private data.*

Contents:

- [Features per operating system](#features-per-operating-system)
- [Download](#download)
- [First run on Windows](#first-run-on-windows)
- [First run on macOS](#first-run-on-macos)
- [First run on Linux](#first-run-on-linux)
- [Use Cornwall](#use-cornwall)
- [Where Cornwall keeps its data](#where-cornwall-keeps-its-data)
- [Delete all data](#delete-all-data)
- [Build from source](#build-from-source)
- [Security](#security)
- [License](#license)

Cornwall shows:

- The current download and upload speed, with a graph of the last 5 minutes.
- The network traffic of each app.
- The open network connections.
- The devices on your home network.
- Your data use in the current month, compared to your data cap.
- Alerts for a new device, a new app and your data cap.

On Windows and Linux, Cornwall can also block the network traffic of an app and limit the upload speed of an app.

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
| Block an app | Yes, as administrator | No | Yes, with your password (see [Linux](#block-and-limit-apps-on-linux)) |
| Upload speed limit per app | Yes, as administrator | No | Yes, with your password |
| Download speed limit per app | No | No | No |
| Tray icon (menu bar on macOS) | Yes | Yes | Yes, if the desktop shows tray icons |

Linux is tested on Ubuntu 24.04 (CI and WSL2).
Please report problems on other distributions.

On macOS, Cornwall only monitors.
To block an app on macOS, a program needs a signed network extension.
A network extension must be installed in `/Applications`.
Thus, a portable app cannot block apps on macOS.

## Download

1. Go to the [Releases](https://github.com/sekacorn/Cornwall/releases) page.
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

Cornwall needs the Microsoft Edge WebView2 Runtime.
Most installations of Windows 10 and Windows 11 have it.
Windows 10 LTSC and some minimal installations of Windows do not have it.
If Cornwall does not start, install the runtime:

- Run `winget install Microsoft.EdgeWebView2Runtime`, or
- Download the Evergreen installer from [Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/).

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

You can also install the FUSE 2 library. Then the AppImage starts normally:

- Ubuntu 24.04 and later: `sudo apt install libfuse2t64`
- Older Debian and Ubuntu versions: `sudo apt install libfuse2`

The file `Cornwall-linux-x64` is smaller, but it uses the WebKitGTK 4.1 library of your system.
Ubuntu 22.04 and later, Fedora and most GNOME desktops have this library.
On other systems, install the package `libwebkit2gtk-4.1-0` (Debian and Ubuntu) or `webkit2gtk4.1` (Fedora).

Cornwall does not need root rights on Linux.
You do not need `sudo`. If you start Cornwall with `sudo`, the window runs as root and Cornwall shows a message about this.
Blocks and upload limits ask for your password when Cornwall needs them (see [Block and limit apps on Linux](#block-and-limit-apps-on-linux)).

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

### Block and limit apps on Linux

The first time that you block or limit an app, Linux asks for your password.
Cornwall then starts a small helper with root rights (the same file, started with `pkexec`).
The Cornwall window does not get root rights.

The helper does these steps:

1. It puts each process of the app in its own control group (cgroup), in `/sys/fs/cgroup/cornwall`.
   Linux tells the helper when a program starts, so a new process of the app goes into the group at once.
2. To block the app, it adds firewall rules (the nftables table `inet cornwall`).
   The rules drop all traffic of the group, except traffic on the same computer (loopback).
3. To limit the upload speed, it adds a queue with a speed limit (`tc`, HTB) to each network interface that has a default route.
4. It closes the open connections of a blocked app, because a connection keeps the group in which it opened.

The helper changes only the processes of your user account.
The same program of another user, or a program that runs as root (for example with `sudo`), is not blocked or limited.
The **Block & Limit** tab shows the user: "Rules apply to: <user>".
If you start Cornwall with `sudo`, the rules apply to the user who typed `sudo`.

The blocks and limits work only while Cornwall runs.
When you close Cornwall, the helper removes its rules, its queues and its groups.
If the helper is stopped by force, the next helper removes the old rules when it starts.
You can also remove them with **Remove all Cornwall rules** in **Settings**, or with `Cornwall --cleanup`.
The next time that Cornwall starts with saved blocks or limits, Linux asks for your password again.
If you do not give the password, the blocks and limits stay off until you block or limit an app again.

These are the limits:

- You need Linux 5.13 or later, cgroup v2, and the programs `nft` (package `nftables`), `tc` (package `iproute2`) and `pkexec` (package `polkit` or `pkexec`).
  Ubuntu 22.04 and later and Fedora 36 and later have all of them.
  If one is missing, Cornwall shows which one in the Block & Limit tab.
- The kernel must have the nftables socket match (`CONFIG_NFT_SOCKET`).
  Cornwall tests this when the helper starts.
  WSL kernels do not have it. On WSL, blocks and limits are off, but monitoring works.
- A block or limit also covers the programs that the app starts.
- A limit applies only to the connections that the app opens after you set it.
- Some Linux kernels do not let Cornwall close the open connections.
  Then the open connections of a blocked app stay until the app closes them. Restart the app to stop them.
- Linux cannot limit the download speed of an app this way.
- Cornwall does not change the network queue of an interface if another program set it up (for example `cake`).
  Then upload limits are off for that interface.
- Apps from Flatpak and Snap can show another program path. Cornwall then can miss some of their processes.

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
- **Block & Limit** (Windows and Linux): select **Permanent**, **15 min** or **1 h**, then click **Block** next to an app.
  Click **Unblock** to remove a block.
  Cornwall removes a temporary block when its time ends.
  On Windows, Cornwall must run as administrator to do this.
  If Cornwall is closed, or runs without administrator rights, when the time ends, the block stays.
  Cornwall then removes the block in the first minute after it starts again as administrator.
  On Linux, a block works only while Cornwall runs (see [Block and limit apps on Linux](#block-and-limit-apps-on-linux)).
  To limit the upload speed of an app, select a value in **Upload limit**, then click **Limit upload** next to the app.
  Click **Remove limit** to remove a limit.
  On Windows, a block or limit applies to the program for all user accounts on the computer.
  On Linux, it applies only to your user account.
- **Settings**: turn each alert on or off. Turn on host names and places for the Connections tab. Add the IEEE list for the **Maker** column of the Devices tab.
  Click **Remove all Cornwall rules…** to remove every block and upload limit (see [Remove all Cornwall rules](#remove-all-cornwall-rules)).

### Remove all Cornwall rules

Use this when rules stay after a crash, or before you delete Cornwall.
Cornwall removes every block and upload limit that it made, also rules that are not in its list (for example from another copy of Cornwall).
Then it empties the list in the **Block & Limit** tab and shows each item that it removed.

To use the app:

1. Open **Settings**.
2. Click **Remove all Cornwall rules…**.
3. Click **Yes, remove all**.

To use a terminal:

- Windows: open a terminal as administrator and run `Cornwall-windows-x64.exe --cleanup`.
- Linux: run `./Cornwall-linux-x64.AppImage --cleanup`. Linux asks for your password.
  With `sudo`, Cornwall removes the rules as root, then empties the saved list as the user who typed `sudo`.
  Close Cornwall first, so that its helper does not set the rules again.

On Windows, Cornwall must run as administrator.
On macOS, Cornwall makes no rules.

### Upload limits

Cornwall uses the QoS policies of Windows to limit the upload speed of an app.
It does not use a driver.
Windows cannot limit the download speed of an app without a driver, so Cornwall does not do that.

Windows removes the limits when it restarts.
Cornwall keeps the list of limits and turns them on again when it starts as administrator.
If Cornwall does not run as administrator after a restart, the apps have no limits.

On Linux, Cornwall uses `tc` and nftables. See [Block and limit apps on Linux](#block-and-limit-apps-on-linux).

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
  Settings shows the credit that the license of the file requires (DB-IP or MaxMind GeoLite2).
  Cornwall finds the type of the file in the file itself.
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

If you installed Cornwall with Homebrew, Cornwall always uses the data folder of the operating system.
The package manager replaces the program folder when it updates Cornwall. Thus, the data does not go there.

The data folder contains one SQLite database, `cornwall.db`.
Cornwall keeps the traffic history for 90 days.

## Delete all data

1. On Windows, remove all rules first (see [Remove all Cornwall rules](#remove-all-cornwall-rules)).
   If you do not do this step, the firewall rules stay after you delete the data.
   Windows removes upload limits when it restarts.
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
It then publishes them with `SHA256SUMS.txt` on the Releases page.
The workflow stops if the tag and the version in `tauri.conf.json` are not the same.
It also signs the macOS file with an ad-hoc signature, and it tests the Linux helper from the AppImage with pkexec.
To build and test them without a release, start the `Release` workflow by hand on GitHub (**Actions**, **Release**, **Run workflow**).
Select a branch and keep **dry_run** selected.
A dry run publishes nothing. The files stay as workflow artifacts.
You can also start a dry run with `gh workflow run release.yml --ref <branch>`.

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

Give each token an expiry date. Make a new token before the old one expires.

The winget step also needs the fork `sekacorn/winget-pkgs`, and the package must already be in winget.
If a Cornwall pull request is already open at `microsoft/winget-pkgs`, the winget step stops and shows its number.
Close that pull request or wait until it is merged. Then submit the version again.

To submit a version to winget by hand, start the `winget` workflow (**Actions**, **winget**, **Run workflow**).
Type the version, for example `0.4.0`, or keep `latest` for the latest release.
You can also run `gh workflow run winget.yml -f version=0.4.0`.

### Project layout

| Folder | Contents |
|---|---|
| `crates/cornwall-core/` | The engine. It has no Tauri dependency. |
| `src-tauri/` | The Tauri 2 desktop app. |
| `ui/` | The React and TypeScript user interface. |
| `scripts/` | Helper scripts. `gen-icons.mjs` makes the placeholder icons. `ci-appimage-helper.sh` tests the Linux helper in the release workflow. |
| `packaging/` | The Homebrew formula template that the release workflow uses. |

To make the icons again, run `npm run icons`.

## Security

To report a security problem, see [SECURITY.md](SECURITY.md).
That file also tells what Cornwall does with administrator rights and root rights.

## License

Cornwall is licensed under the Apache License, Version 2.0.
Read the [LICENSE](LICENSE) file for the full text.
