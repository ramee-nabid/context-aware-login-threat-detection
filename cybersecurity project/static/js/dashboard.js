
function togglePassword() {

    const passwordField = document.getElementById("password");
    const toggleButton = document.querySelector(".password-toggle");

    if (!passwordField || !toggleButton) {
        return;
    }

    if (passwordField.type === "password") {

        passwordField.type = "text";
        toggleButton.textContent = "Hide";

    } else {

        passwordField.type = "password";
        toggleButton.textContent = "Show";
    }
}


// Automatically hide notifications
document.addEventListener("DOMContentLoaded", function () {

    const messages = document.querySelectorAll(".flash");

    messages.forEach(function (message) {

        setTimeout(function () {

            message.style.transition = "opacity 0.5s ease";
            message.style.opacity = "0";

            setTimeout(function () {
                message.remove();
            }, 500);

        }, 5000);

    });

});
document.addEventListener("DOMContentLoaded", function () {

    const locationElement = document.getElementById("login-location");

    if (!locationElement) return;

    fetch("/api/location")
        .then(response => response.json())
        .then(data => {
            locationElement.textContent =
                data.available
                    ? data.location
                    : data.message;
        })
        .catch(() => {
            locationElement.textContent =
                "Location detection unavailable";
        });

});
