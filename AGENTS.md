# Repository Guidelines

## Project Structure

Waybridge is a Python 3 terminal manager for Xray VLESS proxies. The application lives in `waybridge.py`. Start with `main()` for CLI dispatch, `menu()` for interactive commands, `parse()` for VLESS links, and `config()` and `run()` for Xray configuration and process management.

Tests live alongside the application in `test_waybridge.py`. The launchers are `start.sh` and `start.bat`. The systemd unit `waybridge.service` contains machine-specific paths and a username. Update `README.md` when changing commands, settings, or setup instructions.

## Development Commands

Run commands from the repository root. Waybridge uses the Python standard library and needs no build step.

- `./start.sh menu` opens the menu on Linux or macOS and skips autoconnect. Use `start.bat menu` on Windows.
- `python3 -m unittest -v` runs the full test suite.
- `python3 -m unittest test_waybridge.LinkTests` runs the link parsing tests.
- `./start.sh check` and `./start.sh check-tun` ask Xray to validate the selected server’s proxy and TUN configurations without starting a connection. These commands may download Xray. Set `XRAY_BIN` to select a local binary.

## Coding Style

Use four spaces for indentation, `snake_case` for functions and variables, `PascalCase` for classes, and `UPPER_CASE` for constants. Follow the surrounding single-quoted string style. No formatter or linter is configured. When adding a saved setting, supply a default in `load()` so older state files still work.

## Testing Guidelines

Group related cases in `unittest.TestCase` classes ending in `Tests`. Name methods after the behavior, such as `test_unknown_parameter_rejected`. Add a focused regression test for each fix. Mock downloads, subprocesses, and routing commands with `unittest.mock`. Use temporary directories for state. No coverage threshold is configured.

## Commits and Pull Requests

Follow the short, imperative subjects in Git history, such as `Fix macOS TUN upstream routing`. In pull requests, describe the user-visible change, link relevant issues, and list the commands and platforms tested. Distinguish mocked tests from live Xray checks. For menu changes, include a short terminal transcript with credentials and subscription URLs removed.
