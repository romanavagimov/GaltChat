const searchInput = document.getElementById("user-search");
const searchResults = document.getElementById("search-results");

let selectedUser = null;
let searchTimer;
let searchVersion = 0;

searchInput.addEventListener("input", function () {
    clearTimeout(searchTimer);

    const query = searchInput.value.trim();
    const version = ++searchVersion;

    searchResults.replaceChildren();

    if (query.length === 0) {
        return;
    }

    searchTimer = setTimeout(function () {
        searchUsers(query, version);
    }, 300);
});


async function searchUsers(query, version) {
    try {
        const response = await fetch(
            "/api/users?q=" + encodeURIComponent(query)
        );

        if (!response.ok) {
            throw new Error("Search failed.");
        }

        const users = await response.json();

        if (version !== searchVersion) {
            return;
        }

        searchResults.replaceChildren();

        if (users.length === 0) {
            const message = document.createElement("p");
            message.textContent = "No users found.";
            searchResults.appendChild(message);
            return;
        }

        users.forEach(function (user) {
            const button = document.createElement("button");

            button.className = "user-result";
            button.textContent = user.username;

            button.addEventListener("click", function () {
                selectUser(user);
            });

            searchResults.appendChild(button);
        });

    } catch (error) {
        if (version === searchVersion) {
            searchResults.textContent = "Unable to search users.";
        }

        console.error(error);
    }
}


async function selectUser(user) {
    selectedUser = user;

    const chatArea = document.querySelector(".chat-area");

    chatArea.innerHTML = `
        <div class="chat-window">

            <div class="chat-header">
                <div class="user-avatar" id="chat-avatar"></div>

                <div class="chat-user-info">
                    <h2 id="chat-username"></h2>
                    <p>Encrypted conversation</p>
                </div>
            </div>

            <div class="message-list" id="message-list">
                <div class="chat-notice" id="chat-status">
                    Establishing encryption...
                </div>
            </div>

            <form class="message-form" id="message-form">
                <input
                    type="text"
                    id="message-input"
                    placeholder="Type a message..."
                    maxlength="2000"
                    autocomplete="off"
                    required
                    disabled
                >

                <button type="submit" disabled>Send</button>
            </form>

        </div>
    `;

    const chatWindow = chatArea.querySelector(".chat-window");
    const form = document.getElementById("message-form");
    const input = document.getElementById("message-input");
    const sendButton = form.querySelector("button");
    const status = document.getElementById("chat-status");

    document.getElementById("chat-username").textContent =
        user.username;

    document.getElementById("chat-avatar").textContent =
        user.username.charAt(0).toUpperCase();

    searchInput.value = "";
    searchResults.replaceChildren();
    searchVersion++;

    try {
        if (!currentIdentity) {
            throw new Error("Encryption keys are not ready.");
        }

        const recipientPublicKey = await fetchPublicKey(user.id);

        const conversationKey = await deriveSharedKey(
            currentIdentity.privateKey,
            recipientPublicKey,
            currentIdentity.user.id,
            user.id
        );

        if (!chatWindow.isConnected) {
            return;
        }

        status.textContent =
            "Encryption enabled. Peer identity unverified.";

        await loadMessages(user.id, conversationKey, chatWindow);

        if (!chatWindow.isConnected) {
            return;
        }

        input.disabled = false;
        sendButton.disabled = false;

        form.addEventListener("submit", async function (event) {
            event.preventDefault();

            const message = input.value.trim();

            if (!message || sendButton.disabled) {
                return;
            }

            sendButton.disabled = true;

            try {
                await sendEncryptedMessage(
                    message,
                    user.id,
                    conversationKey
                );
                
                loadConversations();
                
                input.value = "";

                await loadMessages(
                    user.id,
                    conversationKey,
                    chatWindow
                );

            } catch (error) {
                alert(error.message);
                console.error(error);

            } finally {
                sendButton.disabled = false;
                input.focus();
            }
        });

    } catch (error) {
        status.textContent = error.message;
        console.error(error);
    }
}


function displayMessage(message, isOutgoing, createdAt) {
    const messageList = document.getElementById("message-list");

    const bubble = document.createElement("div");

    bubble.className = isOutgoing
        ? "message outgoing"
        : "message incoming";

    const text = document.createElement("p");
    text.textContent = message;

    const time = document.createElement("span");
    time.className = "message-time";

    const messageDate = createdAt
        ? new Date(createdAt.replace(" ", "T") + "Z")
        : new Date();

    time.textContent = messageDate.toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit"
    });

    bubble.appendChild(text);
    bubble.appendChild(time);

    messageList.appendChild(bubble);

    messageList.scrollTop = messageList.scrollHeight;
}

// Initialize encryption keys when the dashboard loads.
let currentIdentity = null;

initializeUserKeys()
    .then(function (identity) {
        currentIdentity = identity;
        console.log("Cryptographic keys ready.");
        loadConversations();
    })
    .catch(function (error) {
        console.error("Key initialization failed:", error);
        alert("Unable to initialize encryption keys.");
    });

// Encrypt a message before sending it to the server.
async function sendEncryptedMessage(
    message, recipientId, conversationKey
) {
    const encrypted = await encryptMessage(
        message,
        conversationKey,
        currentIdentity.user.id,
        recipientId
    );

    const response = await fetch("/api/messages", {
        method: "POST",

        headers: {
            "Content-Type": "application/json"
        },

        body: JSON.stringify({
            recipient_id: recipientId,
            ciphertext: encrypted.ciphertext,
            nonce: encrypted.nonce
        })
    });

    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error);
    }

    return data;
}

// Retrieve encrypted messages and decrypt them locally.
async function loadMessages(
    userId, conversationKey, chatWindow
) {
    const response = await fetch(
        "/api/messages/" + userId
    );

    if (!response.ok) {
        throw new Error("Unable to retrieve messages.");
    }

    const messages = await response.json();

    const renderedMessages = [];

    for (const message of messages) {
        let plaintext;

        try {
            plaintext = await decryptMessage(
                message.ciphertext,
                message.nonce,
                conversationKey,
                message.sender_id,
                message.recipient_id
            );

        } catch (error) {
            plaintext = "[Unable to decrypt message]";
        }

        renderedMessages.push({
            text: plaintext,
            outgoing:
                message.sender_id === currentIdentity.user.id,
            createdAt: message.created_at
        });
    }

    if (!chatWindow.isConnected) {
        return;
    }

    const messageList = chatWindow.querySelector(".message-list");

    messageList.replaceChildren();

    const notice = document.createElement("div");
    notice.className = "chat-notice";
    notice.textContent =
        "Encryption enabled. Peer identity unverified.";

    messageList.appendChild(notice);

    for (const message of renderedMessages) {
        displayMessage(
            message.text,
            message.outgoing,
            message.createdAt
        );
    }
}

let conversationVersion = 0;

async function loadConversations() {
    const version = ++conversationVersion;

    const sidebar = document.querySelector(
        ".conversations"
    );

    try {
        const response = await fetch("/api/conversations");

        if (!response.ok) {
            throw new Error("Unable to load conversations.");
        }

        const conversations = await response.json();

        if (version !== conversationVersion) {
            return;
        }

        const heading = document.createElement("h3");
        heading.textContent = "Messages";

        sidebar.replaceChildren(heading);

        if (conversations.length === 0) {
            const empty = document.createElement("p");
            empty.textContent = "No conversations yet.";
            sidebar.appendChild(empty);
            return;
        }

        for (const user of conversations) {
            const button = document.createElement("button");

            button.className = "user-result";
            button.textContent = user.username;

            button.addEventListener("click", function () {
                selectUser(user);
            });

            sidebar.appendChild(button);
        }

    } catch (error) {
        console.error("Conversation list:", error);
    }
}