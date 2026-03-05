using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace PA_BACKEND.DTOs.Auth
{
    public class RegisterUserDTO : IValidatableObject
    {
        // nombre del usuario
        [Required(ErrorMessage = "El nombre es obligatorio.")]
        [MaxLength(200, ErrorMessage = "El nombre no puede exceder los 200 caracteres.")]
        [RegularExpression(@"^[a-zA-ZáéíóúÁÉÍÓÚñÑ\s]+$", ErrorMessage = "El nombre solo puede contener letras.")]
        public required string FirstName { get; set; }

        // apellido del usuario
        [Required(ErrorMessage = "El apellido es obligatorio.")]
        [MaxLength(200, ErrorMessage = "El apellido no puede exceder los 200 caracteres.")]
        [RegularExpression(@"^[a-zA-ZáéíóúÁÉÍÓÚñÑ\s]+$", ErrorMessage = "El apellido solo puede contener letras.")]
        public required string LastName { get; set; }

        // correo electrónico del usuario   
        [Required(ErrorMessage = "El correo es obligatorio.")]
        [EmailAddress(ErrorMessage = "El formato del correo no es válido.")]
        public required string Email { get; set; }

        // contraseña del usuario
        [Required(ErrorMessage = "La contraseña es obligatoria.")]
        public required string Password { get; set; }

        // contraseña del usuario
        [Required(ErrorMessage = "La contraseña es obligatoria.")]
        [Compare("Password", ErrorMessage = "Las contraseñas no coinciden.")]
        public required string ConfirmPassword { get; set; }
        
        // número de teléfono del usuario
        [Required(ErrorMessage = "El teléfono es obligatorio.")]
        [RegularExpression(@"^\d{10}$", ErrorMessage = "El teléfono debe contener exactamente 10 números.")]
        public required string Phone { get; set; }

        public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
        {
            // lista para almacenar los resultados de validación
            var results = new List<ValidationResult>();
            
            // longitud mínima 8, maxima 25 caracteres
            if (Password.Length < 8 || Password.Length > 25)
                results.Add(new ValidationResult("La contraseña debe tener entre 8 y 25 caracteres.", new[] { nameof(Password) }));

            // sin espacios
            if (Password.Contains(" "))
                results.Add(new ValidationResult("La contraseña no debe contener espacios.", new[] { nameof(Password) }));

            // al menos una letra mayúscula, una letra minúscula, un número y un carácter especial
            var hasUpper = new Regex(@"[A-Z]+");
            var hasLower = new Regex(@"[a-z]+");
            var hasNumber = new Regex(@"[0-9]+");
            var hasSpecial = new Regex(@"[\W_]+");

            if (!hasUpper.IsMatch(Password))
            results.Add(new ValidationResult("La contraseña debe tener al menos una mayúscula.", new[] { nameof(Password) }));

            if (!hasNumber.IsMatch(Password))
                results.Add(new ValidationResult("La contraseña debe tener al menos un número.", new[] { nameof(Password) }));

            if (!hasSpecial.IsMatch(Password))
                results.Add(new ValidationResult("La contraseña debe tener al menos un carácter especial.", new[] { nameof(Password) }));

            // si no se cumplen las reglas, se agregan los errores a la lista de resultados
            return results;
        }
    }
}