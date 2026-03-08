document.addEventListener("DOMContentLoaded", function () {

    const form = document.getElementById("registroForm");

    const nombreInput = document.getElementById("nombre");
    const nombreError = document.getElementById("nombreError");

    const passwordInput = document.getElementById("password");
    const confirmPasswordInput = document.querySelectorAll("input[type='password']")[1];

    const strengthBar = document.getElementById("strengthBar");
    const strengthText = document.getElementById("strengthText");

    const nombreRegex = /^[A-Za-zÁÉÍÓÚáéíóúÑñ\s]+$/;

    // ===== VALIDAR NOMBRE =====
    function validarNombre() {
        if (!nombreRegex.test(nombreInput.value)) {
            nombreError.textContent = "Solo se permiten letras y espacios.";
            return false;
        } else {
            nombreError.textContent = "";
            return true;
        }
    }

    nombreInput.addEventListener("input", validarNombre);

    // ===== VALIDAR COINCIDENCIA DE CONTRASEÑAS =====
    function validarPasswords() {
        if (passwordInput.value !== confirmPasswordInput.value) {
            confirmPasswordInput.setCustomValidity("Las contraseñas no coinciden");
            return false;
        } else {
            confirmPasswordInput.setCustomValidity("");
            return true;
        }
    }

    confirmPasswordInput.addEventListener("input", validarPasswords);

    // ===== BLOQUEAR ENVÍO =====
    form.addEventListener("submit", function (e) {

        const nombreValido = validarNombre();
        const passwordsValidas = validarPasswords();

        if (!nombreValido) {
            e.preventDefault();
            nombreInput.focus();
            return;
        }

        if (!passwordsValidas) {
            e.preventDefault();
            confirmPasswordInput.reportValidity();
            confirmPasswordInput.focus();
            return;
        }

    });

    // ===== INDICADOR DE FUERZA =====
    passwordInput.addEventListener("input", function () {

        const value = passwordInput.value;
        let strength = 0;

        if (value.length >= 8) strength++;
        if (/[A-Z]/.test(value)) strength++;
        if (/[0-9]/.test(value)) strength++;
        if (/[^A-Za-z0-9]/.test(value)) strength++;

        strengthBar.style.width = "0%";
        strengthText.textContent = "";

        switch (strength) {
            case 0:
            case 1:
                strengthBar.style.width = "33%";
                strengthBar.style.backgroundColor = "#ef4444";
                strengthText.textContent = "Contraseña débil";
                strengthText.style.color = "#ef4444";
                break;

            case 2:
            case 3:
                strengthBar.style.width = "66%";
                strengthBar.style.backgroundColor = "#f59e0b";
                strengthText.textContent = "Contraseña media";
                strengthText.style.color = "#f59e0b";
                break;

            case 4:
                strengthBar.style.width = "100%";
                strengthBar.style.backgroundColor = "#22c55e";
                strengthText.textContent = "Contraseña fuerte";
                strengthText.style.color = "#22c55e";
                break;
        }

    });

});