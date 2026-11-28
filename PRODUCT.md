# Anchor Chat

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Next.js App Router, React, TypeScript, WebAuthn PRF, Web Crypto, IndexedDB, Cloudflare Workers and Durable Objects, Base, Foundry, and ERC-4337.

## Product purpose

Send one-to-one encrypted messages by handle. A synced passkey restores account identity across approved devices after sign-out. Account creation sponsors the Base registry transaction.

## Operating context

First delivery is a Base Sepolia preview. Test device and passkey-provider combinations will be confirmed during physical-device acceptance testing.

## Capabilities and constraints

Clients verify device certificates against the on-chain master key. The relay routes and temporarily queues only encrypted message payloads. New devices start with an empty history. Recovery depends on access to the same synced PRF-capable passkey. Device key portability follows browser Web Crypto behavior.
