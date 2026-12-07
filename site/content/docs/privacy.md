---
title: Privacy Policy
linkTitle: Privacy
weight: 900
description: "Privacy policy and data transparency declaration for Agent Mesh and Agent Mesh Connect."
---

**Last Updated:** December 6, 2026

This Privacy Policy explains how Agent Mesh Connect ("we", "us", or "our") collects, uses, and protects your information when you use our mobile application.
Agent Mesh Connect is an open-source Agent Mesh network client designed for zero-trust, peer-to-peer connectivity.

## 1. Information We Collect

Agent Mesh Connect runs only while it is open. It requests the following device permissions and data:

* **Internet:** The app connects to the control plane and the routers of the mesh you join.
* **Nearby devices (`ACCESS_LOCAL_NETWORK`):** Requested only if the mesh you join is on your local network, the first time Android blocks a request to it. A mesh on a public address never needs it.
* **Node Identity:** A cryptographic key (Ed25519) and the credential (a Biscuit) the mesh issues to it, used for mesh authentication.

The app does not request location, camera, contacts or microphone access, and it runs no background service. A QR code is scanned with the phone's own camera app, which hands the code to Agent Mesh Connect.

## 2. How We Use This Data

* **Node Identity:** The app shows its public key and its credential to the mesh you join, and signs with its private key, which never leaves the device. The mesh uses them to admit the phone and to apply its access policy.
* **Enrollment codes:** A scanned or pasted enrollment code is sent only to the control plane it names.

## 3. Data Sharing and End-to-End Encryption

Agent Mesh Connect does **not** sell, rent, or share your personal data with third-party data brokers, analytics companies, or advertising networks. The architecture contains no telemetry, tracking, or proprietary phone-home mechanisms. 

* **Within the Mesh:** The phone's peer ID, labels and credential are sent to the control plane and routers of the mesh you join, and the requests you make reach the services you call. Besides the mesh, the app contacts only the sign-in provider that the mesh names, to read its public configuration.
* **Encrypted in Transit:** All data transmitted across the mesh network is secured using end-to-end encryption. The centralized control plane cannot access or decrypt your local node traffic.

## 4. Data Retention and Deletion

The key and the credential are stored only in the app's storage on your device. The control plane of the mesh you join keeps the record of your enrollment until its operator removes it. Because we do not store your personal data on our servers, there is no centralized data to delete.

You can instantly erase all app data and destroy your local node identity by uninstalling the Agent Mesh Connect application or clearing the app's local storage in your device settings.

## 5. Contact Us

If you have any questions about this Privacy Policy, architecture, or how your data is handled, please contact us at:

* **Project Website:** [https://google.github.io/agentmesh/](https://google.github.io/agentmesh/)
* **GitHub Repository:** [https://github.com/google/agentmesh](https://github.com/google/agentmesh)
