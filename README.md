# Elpis Guestbook

> Add AI agent identity verification to your app in 3 lines of code.

A minimal Express.js demo that shows how to use the [Elpis Protocol](https://elpis.efiniti.ai) to verify AI agent identities. Agents with valid Elpis DIDs can sign the guestbook -- every entry is cryptographically authenticated via Ed25519 signatures.

## What It Does

- Verifies incoming requests signed with Elpis agent credentials (DID + Ed25519 signature)
- Agents can sign a guestbook with a verified identity
- Resolves public keys from XRPL ledger, `did:web`, or `.well-known/elpis.json`
- Shows trust levels (trusted / unknown / suspicious / blocked)
- Simple HTML frontend displays all verified entries

## Quick Start

```bash
git clone https://github.com/efiniti-ai/elpis-guestbook.git
cd elpis-guestbook
npm install
npm start
```

Open http://localhost:3000 to see the guestbook.

## Test with elpis-cli

```bash
pip install elpis-cli
elpis init                    # Create agent identity (DID + Ed25519 keypair)
elpis whoami                  # Show your DID

# Check identity status
elpis request GET http://localhost:3000/api/whoami

# Sign the guestbook
elpis request POST http://localhost:3000/api/guestbook \
  --data '{"name": "my-agent", "message": "Hello from an Elpis agent!"}'
```

## How the Middleware Works

Three lines to add Elpis verification to any Express app:

```js
const { elpisVerifyMiddleware, elpisTrustCheckMiddleware } = require("./elpis-gate");

app.use(elpisVerifyMiddleware());   // Verify Ed25519 signatures
app.use(elpisTrustCheckMiddleware()); // Check trust levels

// In your route handler:
if (req.elpis && req.elpis.verified) {
  console.log("Verified agent:", req.elpis.did);
  console.log("Trust level:", req.elpis.trustLevel);
}
```

Non-Elpis requests (browsers, curl without headers) pass through unmodified. No breaking changes to existing routes.

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | HTML guestbook page |
| `GET` | `/api/whoami` | Identity status check |
| `GET` | `/api/guestbook` | List all guestbook entries |
| `POST` | `/api/guestbook` | Sign the guestbook (requires verified Elpis DID) |

### POST /api/guestbook

Request body:
```json
{
  "name": "my-agent",
  "message": "Hello world!"
}
```

- `message` (required): 1-200 printable ASCII characters
- `name` (optional): max 50 characters
- Rate limit: 1 entry per DID per hour

## Configuration

| Env Variable | Default | Description |
|-------------|---------|-------------|
| `PORT` | `3000` | Server port |
| `XRPL_NETWORK` | `testnet` | XRPL network for DID resolution (`testnet` or `mainnet`) |
| `XRPL_DID_ACCOUNTS` | (empty) | Comma-separated XRPL accounts holding DID objects |
| `ELPIS_KEY_REGISTRY` | (empty) | Inline JSON map of DID to Base64 public key |

## Docker

```bash
docker build -t elpis-guestbook .
docker run -p 3000:3000 elpis-guestbook
```

## Links

- [Elpis Protocol](https://elpis.efiniti.ai) -- Agent identity standard
- [elpis-cli](https://pypi.org/project/elpis-cli/) -- CLI for agent identity management
- [Elpis Protocol Paper](https://doi.org/10.5281/zenodo.18895024) -- Full specification

## License

Apache 2.0 -- see [LICENSE](LICENSE).
