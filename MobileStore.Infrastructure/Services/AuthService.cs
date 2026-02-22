using MobileStore.Application.DTOs;
using MobileStore.Application.Interfaces;
using MobileStore.Domain.Entities;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace MobileStore.Infrastructure.Services
{
    public class AuthService : IAuthService
    {
        private readonly List<User> _users = new();
        private readonly string _jwtKey = "SuperSecretKey12345"; // for demo, store in appsettings later

        public Task<AuthResponseDto> RegisterAsync(RegisterUserDto dto)
        {
            if (_users.Exists(u => u.Email == dto.Email))
                throw new Exception("Email already exists");

            var user = new User
            {
                Id = _users.Count + 1,
                Username = dto.Username,
                Email = dto.Email,
                PasswordHash = HashPassword(dto.Password)
            };

            _users.Add(user);

            var token = GenerateJwtToken(user);
            return Task.FromResult(new AuthResponseDto { Token = token, Username = user.Username });
        }

        public Task<AuthResponseDto> LoginAsync(LoginUserDto dto)
        {
            var user = _users.Find(u => u.Email == dto.Email);
            if (user == null || user.PasswordHash != HashPassword(dto.Password))
                throw new Exception("Invalid credentials");

            var token = GenerateJwtToken(user);
            return Task.FromResult(new AuthResponseDto { Token = token, Username = user.Username });
        }

        private string HashPassword(string password)
        {
            using var sha256 = SHA256.Create();
            var bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(password));
            return Convert.ToBase64String(bytes);
        }

        private string GenerateJwtToken(User user)
        {
            var tokenHandler = new JwtSecurityTokenHandler();
            var key = Encoding.ASCII.GetBytes(_jwtKey);

            var tokenDescriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(new Claim[]
                {
                    new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                    new Claim(ClaimTypes.Name, user.Username)
                }),
                Expires = DateTime.UtcNow.AddHours(1),
                SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256Signature)
            };

            var token = tokenHandler.CreateToken(tokenDescriptor);
            return tokenHandler.WriteToken(token);
        }
    }
}