#!/usr/bin/env bash
# Cross-builds SecureErase for Windows x64 on Linux/macOS: runs the tests, then publishes both executables
# (self-contained, single file) into ./publish. Requires the .NET 8 SDK (dotnet) on PATH.
set -euo pipefail
cd "$(dirname "$0")"

export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
CONFIG="${CONFIGURATION:-Release}"

echo "== test =="
dotnet test SecureErase.sln -c "$CONFIG"

echo "== publish =="
rm -rf publish
dotnet publish src/SecureErase.Cli -c "$CONFIG" -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -o publish/cli
dotnet publish src/SecureErase.Gui -c "$CONFIG" -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish/gui

for exe in publish/cli/secure-erase.exe publish/gui/SecureErase.exe; do
  [ -f "$exe" ] || { echo "missing: $exe" >&2; exit 1; }
done
ls -l publish/cli/secure-erase.exe publish/gui/SecureErase.exe
