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


function selectUser(user) {
    selectedUser = user;

    const chatArea = document.querySelector(".chat-area");

    chatArea.innerHTML = `
        <div class="chat-window">

            <div class="chat-header">
                <div class="user-avatar" id="chat-avatar"></div>

                <div class="chat-user-info">
                    <h2 id="chat-username"></h2>
                    <p>Private conversation</p>
                </div>
            </div>

            <div class="message-list" id="message-list">
                <div class="chat-notice">
                    Encryption is not enabled yet.
                </div>
            </div>

            <form class="message-form" id="message-form">
                <input
                    type="text"
                    id="message-input"
                    placeholder="Type a test message..."
                    maxlength="2000"
                    autocomplete="off"
                    required
                >

                <button type="submit">Send</button>
            </form>

        </div>
    `;

    document.getElementById("chat-username").textContent =
        user.username;

    document.getElementById("chat-avatar").textContent =
        user.username.charAt(0).toUpperCase();

    searchInput.value = "";
    searchResults.replaceChildren();

    searchVersion++;

    document.getElementById("message-form")
        .addEventListener("submit", function (event) {
            event.preventDefault();

            const input = document.getElementById("message-input");
            const message = input.value.trim();

            if (!message) {
                return;
            }

            displayMessage(message, true);

            input.value = "";
            input.focus();
        });
}


function displayMessage(message, isOutgoing) {
    const messageList = document.getElementById("message-list");

    const bubble = document.createElement("div");

    bubble.className = isOutgoing
        ? "message outgoing"
        : "message incoming";

    const text = document.createElement("p");
    text.textContent = message;

    const time = document.createElement("span");
    time.className = "message-time";

    time.textContent = new Date().toLocaleTimeString([], {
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
    })
    .catch(function (error) {
        console.error("Key initialization failed:", error);
        alert("Unable to initialize encryption keys.");
    });