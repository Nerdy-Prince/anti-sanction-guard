# <img src=".github/np/logo.svg" width="44" height="44" align="absmiddle" alt=""> AntiSanction Guard for Chrome

Choose a proxy and check which IP address websites see. The optional kill switch blocks browser traffic if your proxy connection drops.

![AntiSanction Guard — Proxy controls for Chrome](.github/np/banner.png)

<p align="center">
  <a href="https://github.com/Nerdy-Prince/anti-sanction-guard/releases/latest"><strong>Download</strong></a> &nbsp; · &nbsp;
  <a href="#quick-start">Quick start</a> &nbsp; · &nbsp;
  <a href="docs/port-guide.mp4">Setup video</a> &nbsp; · &nbsp;
  <a href="docs/fa.md"><strong>راهنمای فارسی</strong></a>
</p>

**AntiSanction Guard** lets you route Chrome through a proxy you choose or monitor an existing VPN connection. It shows the address you selected separately from the public IP seen by an external check. You supply the proxy or VPN.

> [!IMPORTANT]
> Iranian domains on the direct list bypass the extension’s proxy. If you need every site to use the same exit, this routing policy may not suit you.

## Quick start

1. **Install.** Extract the extension ZIP from [Releases](https://github.com/Nerdy-Prince/anti-sanction-guard/releases/latest). Open `chrome://extensions`, enable **Developer mode**, then choose **Load unpacked** and select the folder containing `manifest.json`.
2. **Copy the address.** In your VPN client, enable proxy mode and copy its local proxy address, not its dashboard URL.
3. **Select the route.** Paste the address into **PORT** in Options. For example, `socks5://127.0.0.1:45678` sets the protocol, host and port together. Use the port shown by your own client.
4. **Verify the exit.** Enable the extension, choose **CONNECT** and compare the reported public IP with the exit you expect. If they differ, stop and check the client and selected route.

<details>
<summary>Illustrated setup and video walkthroughs</summary>

[![Copy the proxy address, review the fields and verify the exit](docs/port-guide.png)](docs/port-guide.mp4)

[Setup video (MP4)](docs/port-guide.mp4) · [Earlier popup tour (MP4)](docs/demo.mp4)

</details>

## Reading the connection status

| What you see | What it means |
| --- | --- |
| Selected address | Your requested route. If the client rotates its port, paste the new address. There is no automatic port scan. |
| **CHECK TYPED PORT** | A local check for `127.0.0.1`, `localhost` or `[::1]`. Only plain HTTP gets a listener check. SOCKS and HTTPS can remain unverified until you connect. |
| Verified exit IP | The public address observed for the check request. It does not prove that every domain uses that route. |
| Country unavailable | Location data is missing. This alone does not show that the proxy failed. |

## Privacy and compatibility

The extension includes a kill switch, WebRTC controls and options to align browser locale and time zone with the measured exit. IP and location checks contact external services, which can see the address used for those requests.

A user reported no observed leaks while testing **Muse (میوز)**, **Claude** and **ChatGPT** with the expected exit IP. This is a compatibility report, not a guarantee across networks or browser versions.

## Development

Run `npm ci` and `npm test` from the repository root. Build an unpacked extension ZIP with `bash scripts/package.sh`. When reporting a problem, include your Chrome version, proxy protocol and steps to reproduce. Remove addresses, credentials and identifying screenshots first.

[Release notes](docs/v3.6.1.md) · [Report an issue](https://github.com/Nerdy-Prince/anti-sanction-guard/issues) · [License: MITNC-1.0](LICENSE) · [Nerdy Prince](https://github.com/Nerdy-Prince)


[GitHub](https://github.com/Nerdy-Prince) · [X](https://x.com/Nerdy_Prince1) · [Star this project](https://github.com/Nerdy-Prince/anti-sanction-guard/stargazers)
