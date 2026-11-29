# Campus Emergency Notification System (COEN 366)

You need Python 3.10 or newer. Nothing else needs to be installed.

On Windows, if `python` is not found, type `py` instead (for example `py server.py`).

## Step 1: Start the server
Open a terminal in this folder and run:
```
python server.py
```
Leave it open. It prints the server's IP address, which you need if clients run on other computers.

## Step 2: Start the clients
Open a new terminal for each client. Every client on the same computer needs different port numbers:
```
python client.py --server 127.0.0.1 --udp-port 5001 --tcp-port 6001
python client.py --server 127.0.0.1 --udp-port 5002 --tcp-port 6002
python client.py --server 127.0.0.1 --udp-port 5003 --tcp-port 6003
```
If the server is on another computer, replace `127.0.0.1` with the IP address it printed.

### Or use the window (graphical client)
Instead of typing commands, you can open a client window:
```
python client_gui.py
```
1. Enter a name, pick a role and click **Join**. Ports are chosen automatically, so you can open several windows on the same computer.
2. **Alerts** tab:
   - Subscribe to locations and categories.
   - See your alerts. A colored banner appears when a new one arrives.
   - Download an alert's attachment.
   - Report your safety status.
3. **Publish** tab:
   - Create an incident. **Choose...** copies the file you pick into `attachments/` for you.
   - Update or close incidents you created.
4. **Messages log** tab: shows every message sent and received.

You can mix windows and terminal clients.

## Step 3: Try it out
Type these commands in the client terminals:

1. In client 1: `register Alice SUBSCRIBER`, then `subscribe HALL FIRE`
2. In client 2: `register Bob SUBSCRIBER`, then `subscribe ALL ALL`
3. In client 3: `register CampusSecurity PUBLISHER`
4. Create a folder named `attachments` next to `client.py` and put a file named `Hall Map.pdf` inside it.
5. In client 3: `publish FIRE HALL CRITICAL "Fire Alarm" "Evacuate Building" "Hall Map.pdf"`
   It prints an incident ID such as `INC101`. Alice and Bob receive the alert.
6. In client 1: `download INC101 "Hall Map.pdf"`. The file is saved in `downloads/Alice/INC101/`.
7. In client 1: `status INC101 SAFE`
8. In client 3: `update INC101 WARNING "Fire controlled" "Stay outside"`
9. In client 2: `sync`, then `alerts`
10. In client 3: `close INC101 "Building reopened"`. Alice and Bob receive an ALL CLEAR.

## All client commands
| Command | What it does |
|---|---|
| `register <name> <role>` | Joins the system. Role: `SUBSCRIBER`, `PUBLISHER` or `BOTH` |
| `deregister` | Leaves the system |
| `subscribe <location> <category>` | Get alerts for a place and type |
| `unsubscribe <location> <category>` | Stop getting those alerts |
| `publish <category> <location> <severity> "<title>" "<description>" "<file>"` | Create an incident. The file is optional |
| `update <id> <severity> "<title>" "<description>"` | Change an incident you created |
| `close <id> "<reason>"` | End an incident you created |
| `status <id> <status>` | Report `SAFE`, `NEED_HELP` or `LEFT_AREA` |
| `download <id> "<file>"` | Download an incident's file |
| `sync` | Get all current alerts from the server |
| `alerts` | Show the alerts you have |
| `info` | Show your settings |
| `help` / `quit` | Show help / exit |

- Locations: `HALL`, `EV`, `JMSB`, `LOYOLA`, `SGW`, `ALL`
- Categories: `FIRE`, `SECURITY`, `WEATHER`, `POWER`, `BUILDING`, `GENERAL`, `ALL`
- Severities: `INFO`, `WARNING`, `CRITICAL`
- Put quotes around anything that has spaces.

Server commands (typed in the server terminal): `users`, `stats`, `quit`.

## Testing failures
- **Lost messages:** add `--loss 0.5` to a client. The server resends CRITICAL alerts up to 3 times.
- **Server crash:** close the server and start it again. Nothing is lost. Clients type `register` again with the same name, then `sync`.

## Run the automated tests
```
python test_phase3.py
```
It should end with `OK`.

## Bonus features (optional)
These are off unless you add the option when starting the program.

| Feature | Add to server | Add to client |
|---|---|---|
| Live dashboard with a campus map | `--dashboard 8080`, then open http://127.0.0.1:8080 in a browser | |
| Password login | `--auth publishers` | `--password pw123` |
| Encrypted file transfers (TLS) | `--tls` | `--tls` (every client must use it) |
| Smarter resending of alerts | `--smart-retx` | |
| Smaller downloads (compression) | | `--compress` |
| Share downloaded files with others | | `--share` |
| Retry a failed download from another source | | `--retries 3` |

Before using `--auth`, create a password once:
```
python server.py --add-user CampusSecurity PUBLISHER pw123
```

Example with everything on:
```
python server.py --auth publishers --tls --smart-retx --dashboard 8080
python client.py --udp-port 5001 --tcp-port 6001 --tls --compress --share --retries 3
python client.py --udp-port 5002 --tcp-port 6002 --tls --compress --retries 3
python client.py --udp-port 5003 --tcp-port 6003 --tls --password pw123
```

CRITICAL alerts are always handled before less urgent work. This priority handling is always on and needs no option.

## Files
| File or folder | What it is |
|---|---|
| `server.py` | The server |
| `client.py` | The client (typed commands) |
| `client_gui.py` | The client in a window |
| `common.py` | Code shared by both |
| `extras.py` | Bonus features |
| `dashboard.py` | The web dashboard |
| `test_phase3.py` | Automated tests |
| `CHANGES.md` | List of changes made in the final review |
| `certs/` | Certificate used by `--tls` |
| `attachments/` | Put files to share here |
| `downloads/` | Downloaded files appear here |
| `data/` | The server's saved data |
| `logs/` | A record of every message sent and received |
