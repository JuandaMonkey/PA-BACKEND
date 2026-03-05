namespace PA_BACKEND.DTOs.Common
{
    public class ResponseAPIDTO<T>
    {
        public bool Success { get; set; }
        public T? Data { get; set; }
        public string? Message { get; set; }
        public string? ErrorCode { get; set; }

        public static ResponseAPIDTO<T> SuccessResult(T data, string message = "Operación realizada correctamente.")
        {
            return new ResponseAPIDTO<T>
            {
                Success = true,
                Data = data,
                Message = message
            };
        }

        public static ResponseAPIDTO<T> FailResult(string message, string? errorCode = null)
        {
            return new ResponseAPIDTO<T>
            {
                Success = false,
                Data = default(T),
                Message = message,
                ErrorCode = errorCode
            };
        }
    }

    public static class ResponseAPIHelper
    {
        public static ResponseAPIDTO<object> Success(string message = "Operación realizada correctamente.")
        {
            return new ResponseAPIDTO<object>
            {
                Success = true,
                Data = new object(),
                Message = message
            };
        }

        public static ResponseAPIDTO<T> SuccessResult<T>(T data, string message = "Operación realizada correctamente.")
        {
            return new ResponseAPIDTO<T>
            {
                Success = true,
                Data = data,
                Message = message
            };
        }

        public static ResponseAPIDTO<object> Fail(string message, string? errorCode = null)
        {
            return new ResponseAPIDTO<object>
            {
                Success = false,
                Data = new object(),
                Message = message,
                ErrorCode = errorCode
            };
        }
    }
}