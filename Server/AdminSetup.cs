using System.Net.Mail;
using System.Text;
using Microsoft.Data.Sqlite;

namespace packet_Analyzer_WireShark_;

// Creates an admin from a console window on the server computer itself:
//     dotnet run -- create-admin      (or CreateAdmin.bat)
// Why here and not on the website: registering on the site always creates a regular user, so nobody can
// become an admin just by knowing (or guessing) an email address. Only someone who can run programs on the
// server computer can make the first admin. After that, admins can promote other users in the admin panel.
// If the email is already registered, that user is promoted to admin and their password is not changed.
public static class AdminSetup
{
    private const int MinPasswordLength = 6; // the same rule as /api/register

    // Returns the process exit code: 0 = done, 1 = cancelled or bad input
    public static int Run()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.InputEncoding = Encoding.UTF8;
        DatabaseManager.Initialize(); // creates the database on a brand-new install

        Console.WriteLine("=== Packet Analyzer - Create admin ===");
        Console.WriteLine();

        var email = Ask("Email", IsValidEmail, "That is not a valid email address.");
        if (email == null)
            return 1;

        using var conn = DatabaseManager.Open();
        var existing = FindUser(conn, email);

        // ----- The email is already registered: promote that user -----
        if (existing != null)
        {
            if (existing.Value.Role == "admin")
            {
                Console.WriteLine($"{existing.Value.FullName} is already an admin. Nothing was changed.");
                return 0;
            }

            Console.Write($"{email} is already registered ({existing.Value.FullName}). Make this user an admin? (y/n): ");
            if (!(Console.ReadLine() ?? "").Trim().StartsWith("y", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Nothing was changed.");
                return 1;
            }

            var promote = conn.CreateCommand();
            promote.CommandText = "UPDATE users SET role = 'admin' WHERE id = $id";
            promote.Parameters.AddWithValue("$id", existing.Value.Id);
            promote.ExecuteNonQuery();
            Console.WriteLine($"{existing.Value.FullName} is now an admin. Their password was not changed.");
            return 0;
        }

        // ----- A new user: ask for the rest of the details -----
        var fullName = Ask("Full name", v => v.Length > 0, "Please type a name.");
        if (fullName == null)
            return 1;

        var password = AskNewPassword();
        if (password == null)
            return 1;

        var insert = conn.CreateCommand();
        insert.CommandText = """
            INSERT INTO users (full_name, email, password_hash, created_at, role)
            VALUES ($name, $email, $hash, $created, 'admin')
            """;
        insert.Parameters.AddWithValue("$name", fullName);
        insert.Parameters.AddWithValue("$email", email);
        insert.Parameters.AddWithValue("$hash", PasswordHasher.Hash(password));
        insert.Parameters.AddWithValue("$created", DateTime.UtcNow.ToString("o"));
        insert.ExecuteNonQuery();

        Console.WriteLine();
        Console.WriteLine($"Admin created: {fullName} ({email}). You can now log in on the site.");
        return 0;
    }

    // Asks until the answer passes the check. Returns null if the input ended (Ctrl+Z / closed window).
    private static string? Ask(string label, Func<string, bool> isValid, string error)
    {
        while (true)
        {
            Console.Write($"{label}: ");
            var answer = Console.ReadLine();
            if (answer == null)
                return null;
            // Input piped from a script can start with an invisible BOM character (U+FEFF) - remove it,
            // otherwise it would be saved as part of the email and the admin could never log in
            answer = answer.Replace("﻿", "").Trim();
            if (isValid(answer))
                return answer;
            Console.WriteLine(error);
        }
    }

    // The password is typed twice (hidden), so a typo does not lock the admin out
    private static string? AskNewPassword()
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            Console.Write($"Password (at least {MinPasswordLength} characters): ");
            var password = ConsoleInput.ReadPassword();
            if (password.Length < MinPasswordLength)
            {
                Console.WriteLine($"The password must be at least {MinPasswordLength} characters.");
                continue;
            }

            Console.Write("Type the password again: ");
            if (ConsoleInput.ReadPassword() == password)
                return password;
            Console.WriteLine("The two passwords are not the same.");
        }

        Console.WriteLine("Too many attempts. Nothing was changed.");
        return null;
    }

    private static bool IsValidEmail(string value) =>
        MailAddress.TryCreate(value, out var address) && address.Address == value;

    private static (long Id, string FullName, string Role)? FindUser(SqliteConnection conn, string email)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, full_name, role FROM users WHERE email = $email"; // the column is COLLATE NOCASE
        cmd.Parameters.AddWithValue("$email", email);
        using var r = cmd.ExecuteReader();
        return r.Read() ? (r.GetInt64(0), r.GetString(1), r.GetString(2)) : null;
    }
}
