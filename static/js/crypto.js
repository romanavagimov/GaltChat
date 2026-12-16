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