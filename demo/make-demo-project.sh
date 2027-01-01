#!/bin/bash
set -euo pipefail
D="${1:-$HOME/tattle-demo}"
rm -rf "$D"
mkdir -p "$D/src"
cd "$D"
git init -q
cat > src/billing.py <<'EOF'
import os
import stripe

STRIPE_WEBHOOK_TOLERANCE_SECONDS = 300

def charge_customer(customer_id: str, amount_cents: int, currency: str = "usd") -> dict:
    stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
    intent = stripe.PaymentIntent.create(amount=amount_cents, currency=currency, customer=customer_id)
    return {"id": intent.id, "status": intent.status}

def refund_payment(payment_intent_id: str) -> dict:
    refund = stripe.Refund.create(payment_intent=payment_intent_id)
    return {"id": refund.id, "status": refund.status}

def verify_webhook(payload: bytes, signature_header: str) -> bool:
    secret = os.environ["STRIPE_WEBHOOK_SECRET"]
    try:
        stripe.Webhook.construct_event(payload, signature_header, secret, tolerance=STRIPE_WEBHOOK_TOLERANCE_SECONDS)
        return True
    except stripe.error.SignatureVerificationError:
        return False
EOF
cat > src/config.ts <<'EOF'
export const config = {
  apiBaseUrl: process.env.API_BASE_URL ?? "https://api.demo-billing.example",
  openaiModel: "gpt-6-luna",
  retryAttempts: 3,
  featureFlags: { newCheckout: true, invoicePdf: false },
};

export function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`missing environment variable ${name}`);
  return value;
}
EOF
cat > README.md <<'EOF'
# demo-billing

A tiny synthetic billing service used to demo tattle. Every key in this folder is fake.
EOF
cat > .env <<'EOF'
OPENAI_API_KEY=sk-proj-T4ttl3DemoKeyN0tRealQ8mZx2Lw9Vb7Kc1Rt5Yh3Nj6Pd0Sa4Fg8Hk2Jl
STRIPE_SECRET_KEY=sk_test_51TattleDemoFakeKey0000000000000000000000000000Zq
DATABASE_URL=postgres://billing:hunter2-demo-pass@db.internal.example:5432/billing
EOF
printf '.env\n' > .gitignore
git add src README.md .gitignore
git -c user.name=demo -c user.email=demo@example.com commit -qm "initial billing service"
sed -i.bak 's/currency: str = "usd"/currency: str = "eur"/' src/billing.py && rm -f src/billing.py.bak
cat >> src/billing.py <<'EOF'

def debug_keys() -> str:
    return "OPENAI_API_KEY=sk-proj-T4ttl3DemoKeyN0tRealQ8mZx2Lw9Vb7Kc1Rt5Yh3Nj6Pd0Sa4Fg8Hk2Jl"
EOF
echo "$D"
