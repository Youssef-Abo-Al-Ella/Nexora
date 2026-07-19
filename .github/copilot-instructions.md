# Copilot Instructions

## Project Guidelines
- User builds with MSBuild (Visual Studio generator), not Ninja. The working build directory is `build/` configured with `cmake -B build` using the Visual Studio generator. The `out/build/x64-Debug` Ninja configuration is stale/broken and should be ignored.
- For the DHT refactor in this repo, follow a modular architecture with separate components: DHTManager, LibtorrentSession, AlertDispatcher, KeyManager, and NetworkMonitor. Avoid using singletons, raw pointers, and sleep_for polling. Instead, utilize RAII with thread-safe start/stop mechanisms.