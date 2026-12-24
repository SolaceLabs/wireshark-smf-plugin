[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-v2.0%20adopted-ff69b4.svg)](CODE_OF_CONDUCT.md)

# Wireshark SMF Plugin

## Overview
This project is a plugin for wireshark that will dissect Solace SMF protocol.

## Getting Started Quickly

**Note: The current version of the SMF plugin targets Wireshark 5.0.x. For older Wireshark versions, use the release with the matching MAJOR.MINOR.**

1. Install [Wireshark](https://www.wireshark.org/download.html).
2. Download the corresponding zip file for your platform (Click on "Releases" and in the releases page, click on "Assets" to see the downloadable contents).
3. Unzip the folder and place the .dll (Windows) or .so (Mac/Linux) file in the Wireshark plugin folder, under `epan`. The plugin folder path varies for each OS.

### Windows Plugin Folder
Personal Plugin Folder (version specific, use the wireshark major.minor):

`%APPDATA%\Wireshark\plugins\5.0\epan`

Global Plugin Folder (version specific, use the wireshark major.minor):

`C:\Program Files\Wireshark\plugins\5.0\epan`

### Linux Plugin Folder
Personal Plugin Folder:

`~/.local/lib/wireshark/plugins/5.0/epan`

### macOS Plugin Folder
Personal Plugin Directory:

`~/.local/lib/wireshark/plugins/5-0/epan`

> [!IMPORTANT]
> If you get an error message saying `library load disallowed by system policy` when launching wireshark, you must run this command to allow the plugin to load:
> ```sh
> sudo xattr -d com.apple.quarantine ~/.local/lib/wireshark/plugins/5-0/epan/smf.so
> ```

See [Wireshark Documentation on Plugin Folders](https://www.wireshark.org/docs/wsug_html_chunked/ChPluginFolders.html) for more information on installing plugins.

### Finding Plugin Folders and Verify Installation

1. Open Wireshark
2. Navigate to `Help>About Wireshark`
3. Under the `Folders` tab, you can find the location for global and personal folders
4. After installing the plugin, verify that the plugin is loaded by searching `smf` under the `Plugins` tab

## Building Manually
> [!NOTE]
> If you plan to submit changes, create a fork first and clone from the fork.

### Using wireshark packaged with your Linux distribution

1. Install the dependencies
```sh
# ubuntu
sudo apt install cmake gcc git libxxhash-dev ninja-build pkg-config wireshark-dev

# fedora
sudo dnf install cmake gcc git ninja-build pkgconf wireshark-devel xxhash-devel

# arch linux
sudo pacman -Syu cmake gcc git ninja pkgconf wireshark-cli xxhash
```

2. Clone the repo
```sh
git clone https://github.com/SolaceLabs/wireshark-smf-plugin
# or
git clone <your-fork>/wireshark-smf-plugin
```

3. Enter the repo
```sh
cd wireshark-smf-plugin
```

4. Configure cmake
```sh
# optionally add "-DCMAKE_EXPORT_COMPILE_COMMANDS=1" to export the "compile_commands.json"
cmake -G Ninja -B build
```

5. (optional) If you chose to export the compile commands, you can copy them from build or create a symbolic link
```sh
ln -s build/compile_commands.json
```

6. Build the plugin
```sh
cmake --build build
```

You can then find the plugin at `build/smf.so`.

### Using the Wireshark version targeted by the repo
The Wireshark version the code targets is set in `cmake/WiresharkVersion.cmake`. This is always used on Windows, and on Linux/MacOS when Wireshark is not installed or `-DUSE_SYSTEM_WIRESHARK=OFF` is passed to cmake.

Wireshark is not compiled. CMake downloads the Wireshark source for its headers and, on Windows, the import libraries and third party dependencies from the official release, into `build/_deps`.

> [!NOTE]
> On Windows, you must use the Visual Studio Developer Command Prompt when running the `cmake` commands, and build with `Release` or `RelWithDebInfo` so the plugin uses the same C runtime as the official Wireshark release.

1. Install the dependencies
```sh
# windows
choco install -y visualstudio2022community visualstudio2022-workload-nativedesktop cmake git ninja 7zip

# ubuntu
sudo apt install build-essential cmake curl git libglib2.0-dev ninja-build pkg-config xz-utils zlib1g-dev

# fedora
sudo dnf install cmake curl gcc git glib2-devel ninja-build pkgconf zlib-devel

# arch linux
sudo pacman -Syu cmake curl gcc git glib2 ninja pkgconf zlib

# macos
brew install cmake glib ninja pkgconf
```

2. Clone the repo
```sh
git clone https://github.com/SolaceLabs/wireshark-smf-plugin
# or
git clone <your-fork>/wireshark-smf-plugin
```

3. Enter the repo
```sh
cd wireshark-smf-plugin
```

4. Configure cmake
```sh
# optionally add "-DCMAKE_EXPORT_COMPILE_COMMANDS=1" to export the "compile_commands.json"
cmake -G Ninja -B build -DUSE_SYSTEM_WIRESHARK=OFF
```

5. (optional) If you chose to export the compile commands, you can copy them from build or create a symbolic link
```sh
ln -s build/compile_commands.json
```

6. Build the plugin
```sh
cmake --build build
```

You can then find the plugin at `build/smf.so` or `build/smf.dll`.

## Version Naming Convention
As this plugin is designed for use in Wireshark, the MAJOR.MINOR match the Wireshark versions. I.E. SMF Plugin 4.0.x indicates support for all patches of Wireshark 4.0.

The PATCH version of the plugin differentiates versions of the SMF Plugin. As long as the MAJOR.MINOR of the plugin match the corresponding MAJOR.MINOR Wireshark version, then they are compatible.

## Resources
This is not an officially supported Solace product.

For more information try these resources:
- Ask the [Solace Community](https://community.solace.com)
- The Solace Developer Portal website at: https://solace.dev

## Contributing
Contributions are encouraged! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for details on our code of conduct, and the process for submitting pull requests to us.

## Authors
See the list of [contributors](https://github.com/SolaceLabs/wireshark-smf-plugin/graphs/contributors) who participated in this project.

## License
Wireshark SMF Plugin is licensed under the GNU GPLv2. See the [LICENSE](license.txt) file for details.

## Disclaimer

There is no warranty, expressed or implied, associated with this product.
Use at your own risk.
