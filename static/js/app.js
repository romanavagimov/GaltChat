const loginForm = document.getElementById("login-form");
const registerLink = document.getElementById("register-link");

let isRegistering = false;

registerLink.addEventListener("click", function (event) {
    event.preventDefault();

    isRegistering = !isRegistering;

    document.querySelector(".login-card h2").textContent =
        isRegistering ? "Create account" : "Welcome back";

    document.querySelector(".subtitle").textContent =
        isRegistering
            ? "Join GaltChat."
            : "Sign in to your account.";

    document.querySelector("button").textContent =
        isRegistering ? "Create account" : "Sign in";

    document.querySelector(".register-text").firstChild.textContent =
        isRegistering
            ? "Already have an account? "
            : "Don't have an account? ";

    registerLink.textContent =
        isRegistering ? "Sign in" : "Create account";

    document.getElementById("password").autocomplete =
        isRegistering ? "new-password" : "current-password";
});


loginForm.addEventListener("submit", async function (event) {
    event.preventDefault();

    const username = document.getElementById("username").value;
    const password = document.getElementById("password").value;

    const endpoint = isRegistering
        ? "/api/register"
        : "/api/login";

    try {
        const response = await fetch(endpoint, {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                username: username,
                password: password
            })
        });

        const data = await response.json();

        if (!response.ok) {
            alert(data.error);
            return;
        }

        alert(data.message);

        loginForm.reset();

        if (isRegistering) {

            registerLink.click();
        
        } else {
        
            window.location.href = "/dashboard";
        
        }

    } catch (error) {
        alert("Unable to connect to the server.");
        console.error(error);
    }
});