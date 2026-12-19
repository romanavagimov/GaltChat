// GaltChat Cryptography Module

// Generate an ECDH public and private key pair.
async function generateKeyPair() {
    const keyPair = await window.crypto.subtle.generateKey(
        {
            name: "ECDH",
            namedCurve: "P-256"
        },
        false,
        ["deriveKey", "deriveBits"]
    );

    return keyPair;
}


// Export the public key into a transferable format.
async function exportPublicKey(publicKey) {
    return await window.crypto.subtle.exportKey(
        "jwk",
        publicKey
    );
}


// Import another user's public key.
async function importPublicKey(publicKeyData) {
    return await window.crypto.subtle.importKey(
        "jwk",
        publicKeyData,
        {
            name: "ECDH",
            namedCurve: "P-256"
        },
        true,
        []
    );
}

// Open the local cryptographic key database.
function openKeyDatabase() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open("GaltChatKeys", 1);

        request.onupgradeneeded = function () {
            const db = request.result;

            if (!db.objectStoreNames.contains("keys")) {
                db.createObjectStore("keys", {
                    keyPath: "username"
                });
            }
        };

        request.onsuccess = function () {
            resolve(request.result);
        };

        request.onerror = function () {
            reject(request.error);
        };
    });
}


// Save a user's key pair locally.
async function saveKeyPair(username, keyPair) {
    const db = await openKeyDatabase();

    return new Promise((resolve, reject) => {
        const transaction = db.transaction(
            "keys", "readwrite"
        );

        const store = transaction.objectStore("keys");

        store.add({
            username: username,
            privateKey: keyPair.privateKey,
            publicKey: keyPair.publicKey
        });

        transaction.oncomplete = function () {
            db.close();
            resolve();
        };

        transaction.onabort = function () {
            db.close();
            reject(transaction.error);
        };
    });
}


// Retrieve an existing key pair.
async function loadKeyPair(username) {
    const db = await openKeyDatabase();

    return new Promise((resolve, reject) => {
        const transaction = db.transaction(
            "keys", "readonly"
        );

        const store = transaction.objectStore("keys");
        const request = store.get(username);

        request.onsuccess = function () {
            resolve(request.result || null);
        };

        request.onerror = function () {
            reject(request.error);
        };

        transaction.oncomplete = function () {
            db.close();
        };

        transaction.onabort = function () {
            db.close();
            reject(transaction.error);
        };
    });
}


// Retrieve existing keys or generate new ones.
async function getOrCreateKeyPair(username) {
    const existingKeys = await loadKeyPair(username);

    if (existingKeys) {
        return existingKeys;
    }

    const keyPair = await generateKeyPair();

    try {
        await saveKeyPair(username, keyPair);
        return keyPair;
    } catch (error) {
        // Another browser tab may have created the keys.
        const savedKeys = await loadKeyPair(username);

        if (savedKeys) {
            return savedKeys;
        }

        throw error;
    }
}

// Initialize cryptographic identity for the signed-in user.
async function initializeUserKeys() {
    const userResponse = await fetch("/api/me");

    if (!userResponse.ok) {
        throw new Error("Unable to identify current user.");
    }

    const user = await userResponse.json();

    const keyPair = await getOrCreateKeyPair(
        "user-" + user.id
    );

    const publicKey = await exportPublicKey(
        keyPair.publicKey
    );

    const response = await fetch("/api/keys", {
        method: "POST",

        headers: {
            "Content-Type": "application/json"
        },

        body: JSON.stringify({
            public_key: publicKey
        })
    });

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error);
    }

    console.log("GaltChat cryptographic identity initialized.");

    return {
        user: user,
        privateKey: keyPair.privateKey,
        publicKey: keyPair.publicKey
    };
}


// Retrieve another user's public key from the server.
async function fetchPublicKey(userId) {
    const response = await fetch("/api/keys/" + userId);

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error);
    }

    return await importPublicKey(data.public_key);
}

// Derive a shared AES-256 encryption key.
async function deriveSharedKey(
    privateKey,
    publicKey,
    firstUserId,
    secondUserId
) {
    // Generate the ECDH shared secret.
    const sharedSecret = await window.crypto.subtle.deriveBits(
        {
            name: "ECDH",
            public: publicKey
        },
        privateKey,
        256
    );

    // Import the shared secret for HKDF.
    const keyMaterial = await window.crypto.subtle.importKey(
        "raw",
        sharedSecret,
        "HKDF",
        false,
        ["deriveKey"]
    );

    const encoder = new TextEncoder();

    // Ensure both users use the same conversation context.
    const userIds = [firstUserId, secondUserId]
        .sort((a, b) => a - b);

    // Derive the final AES-256-GCM key.
    const encryptionKey = await window.crypto.subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt: encoder.encode("GaltChat-v1"),
            info: encoder.encode(
                "conversation:" + userIds.join(":")
            )
        },
        keyMaterial,
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );

    return encryptionKey;
}

// Convert binary data into Base64.
function bytesToBase64(data) {
    const bytes = new Uint8Array(data);

    let binary = "";

    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }

    return btoa(binary);
}


// Convert Base64 back into binary data.
function base64ToBytes(base64) {
    const binary = atob(base64);

    return Uint8Array.from(
        binary,
        character => character.charCodeAt(0)
    );
}


// Create authenticated message metadata.
function messageContext(senderId, recipientId) {
    return new TextEncoder().encode(
        `GaltChat-v1:${senderId}:${recipientId}`
    );
}


// Encrypt a plaintext message.
async function encryptMessage(
    message, key, senderId, recipientId
) {
    const nonce = crypto.getRandomValues(
        new Uint8Array(12)
    );

    const plaintext = new TextEncoder().encode(message);

    const ciphertext = await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv: nonce,
            additionalData: messageContext(
                senderId, recipientId
            ),
            tagLength: 128
        },
        key,
        plaintext
    );

    return {
        ciphertext: bytesToBase64(ciphertext),
        nonce: bytesToBase64(nonce)
    };
}


// Decrypt an encrypted message.
async function decryptMessage(
    ciphertext, nonce, key, senderId, recipientId
) {
    const plaintext = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: base64ToBytes(nonce),
            additionalData: messageContext(
                senderId, recipientId
            ),
            tagLength: 128
        },
        key,
        base64ToBytes(ciphertext)
    );

    return new TextDecoder().decode(plaintext);
}

// Generate a SHA-256 fingerprint of a public key.
async function generateFingerprint(publicKey) {
    const exportedKey = await exportPublicKey(publicKey);

    const canonicalKey = JSON.stringify({
        crv: exportedKey.crv,
        kty: exportedKey.kty,
        x: exportedKey.x,
        y: exportedKey.y
    });

    const encodedKey = new TextEncoder().encode(
        canonicalKey
    );

    const hash = await crypto.subtle.digest(
        "SHA-256",
        encodedKey
    );

    const hexadecimal = Array.from(new Uint8Array(hash))
        .map(byte => byte.toString(16).padStart(2, "0"))
        .join("")
        .toUpperCase();

    return hexadecimal.match(/.{4}/g).join(" ");
}

// Generate a unique storage identifier for a trusted peer.
function trustedKeyName(ownerId, peerId) {
    return `galtchat-trusted:${ownerId}:${peerId}`;
}


// Retrieve a previously verified fingerprint.
function getTrustedFingerprint(ownerId, peerId) {
    return localStorage.getItem(
        trustedKeyName(ownerId, peerId)
    );
}


// Store a manually verified fingerprint.
function saveTrustedFingerprint(
    ownerId, peerId, fingerprint
) {
    localStorage.setItem(
        trustedKeyName(ownerId, peerId),
        fingerprint
    );
}


// Check the current fingerprint against the trusted one.
function checkTrustedFingerprint(
    ownerId, peerId, fingerprint
) {
    const trusted = getTrustedFingerprint(
        ownerId, peerId
    );

    if (trusted === null) {
        return "unverified";
    }

    if (trusted === fingerprint) {
        return "verified";
    }

    return "changed";
}