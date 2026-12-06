# SkillNexa Stripe Webhook Integration

## Project Overview

This project implements a secure Stripe Checkout webhook receiver using Python's standard library.

It receives `checkout.session.completed` events, verifies webhook signatures, validates payment information, and forwards successful payment details to an internal logging endpoint.

## Features

- HMAC-SHA256 webhook signature verification
- Timestamp validation with a 300-second tolerance
- Raw request body verification
- JSON payload validation
- Paid and unpaid checkout handling
- Event type filtering
- Payment data forwarding
- Error handling for unavailable logging service
- Health check endpoint

## Technologies Used

- Python
- HTTP Server (`http.server`)
- HMAC and SHA-256
- JSON
- Postman

## Project Files

| File | Description |
|---|---|
| `webhook.py` | Main webhook receiver |
| `logger.py` | Internal payment logging service |
| `send_fixture.py` | Webhook test utility |
| `SkillNexa_Stripe_Webhook.postman_collection.json` | Postman API test collection |

## Setup Instructions

### 1. Clone the repository

```bash
git clone https://github.com/Ayushijat/SkillNexa-Stripe-Webhook-Integration.git
cd SkillNexa-Stripe-Webhook-Integration
```

### 2. Configure environment variables

Windows PowerShell:

```powershell
$env:STRIPE_WEBHOOK_SECRET = "your_test_secret"
$env:LOG_ENDPOINT = "http://127.0.0.1:8001/internal/payment-log"
```

Use the same test secret in your Postman pre-request scripts.

### 3. Start the logger service

Open a terminal and run:

```bash
python logger.py
```

### 4. Start the webhook server

Open another terminal, configure the environment variables, and run:

```bash
python webhook.py
```

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Checks server health |
| POST | `/webhook` | Receives Stripe webhook events |

Webhook server: `http://127.0.0.1:8000`

## Security

The webhook receiver:

- Verifies the Stripe signature using HMAC-SHA256.
- Validates the timestamp to prevent replay attacks.
- Verifies the signature against the exact raw request body.
- Rejects invalid signatures before parsing JSON.
- Validates paid checkout event data before forwarding it.

## Test Cases

The following test scenarios were tested:

1. Valid payment event
2. Invalid signature
3. Stale signature
4. Missing signature
5. Malformed JSON
6. Ignored event type
7. Unpaid checkout
8. Logger unavailable
9. Missing amount total

All nine test scenarios returned their expected results.

## Testing with Postman

Import the included Postman collection:

`SkillNexa_Stripe_Webhook.postman_collection.json`

Make sure both local services are running before testing.

## Author

Aayushi Jat

GitHub: https://github.com/Ayushijat
