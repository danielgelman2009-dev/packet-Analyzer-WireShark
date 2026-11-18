using System.Net;
using System.Net.Mail;
using System.Text;

namespace packet_Analyzer_WireShark_;

// Settings for the site's email account (configuration section "Email").
// The address is in appsettings.json. The password is never written in the code or the project -
// it is kept in user-secrets, outside the project folder (run SetEmailPassword.bat to set it).
public sealed class EmailSettings
{
    public string Host { get; set; } = "smtp.gmail.com";
    public int Port { get; set; } = 587;
    public bool EnableSsl { get; set; } = true;
    public string? Username { get; set; }
    public string? Password { get; set; }
    public string? FromAddress { get; set; }            // defaults to Username
    public string FromName { get; set; } = "Packet Analyzer";
    public string SiteUrl { get; set; } = "http://localhost:5000";

    public string? Sender => string.IsNullOrWhiteSpace(FromAddress) ? Username : FromAddress;
    public bool IsConfigured => !string.IsNullOrWhiteSpace(Host) && !string.IsNullOrWhiteSpace(Sender);
}

// Sends emails from the site's address over SMTP.
public sealed class EmailService
{
    private readonly EmailSettings _settings;
    private readonly ILogger<EmailService> _logger;

    public EmailService(IConfiguration configuration, ILogger<EmailService> logger)
    {
        _settings = configuration.GetSection("Email").Get<EmailSettings>() ?? new EmailSettings();
        _logger = logger;

        if (_settings.IsConfigured)
            _logger.LogInformation("Email: sending as {Sender} via {Host}:{Port}", _settings.Sender, _settings.Host, _settings.Port);
        else
            _logger.LogWarning("Email is not configured - welcome emails will not be sent (see EmailService.cs)");
    }

    // Sent in the background, so registration doesn't wait for the mail server.
    // If sending fails, the user is still registered - the error only goes to the server log.
    public void SendWelcomeInBackground(string toEmail, string fullName)
    {
        if (!_settings.IsConfigured)
            return;

        _ = Task.Run(async () =>
        {
            try
            {
                await SendAsync(toEmail, "ברוך הבא ל-Packet Analyzer 🎉", WelcomeHtml(fullName, toEmail));
                _logger.LogInformation("Welcome email sent to {Email}", toEmail);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Could not send the welcome email to {Email}", toEmail);
            }
        });
    }

    private async Task SendAsync(string to, string subject, string html)
    {
        using var message = new MailMessage
        {
            From = new MailAddress(_settings.Sender!, _settings.FromName, Encoding.UTF8),
            Subject = subject,
            SubjectEncoding = Encoding.UTF8,
            Body = html,
            BodyEncoding = Encoding.UTF8,
            IsBodyHtml = true,
        };
        message.To.Add(new MailAddress(to));

        using var client = new SmtpClient(_settings.Host, _settings.Port)
        {
            EnableSsl = _settings.EnableSsl,
            DeliveryMethod = SmtpDeliveryMethod.Network,
        };
        if (!string.IsNullOrWhiteSpace(_settings.Username))
            client.Credentials = new NetworkCredential(_settings.Username, _settings.Password);

        await client.SendMailAsync(message);
    }

    // Email clients ignore <style> blocks, so the design uses inline styles only
    private string WelcomeHtml(string fullName, string email)
    {
        var name = WebUtility.HtmlEncode(fullName);
        var address = WebUtility.HtmlEncode(email);
        var date = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
        var url = WebUtility.HtmlEncode(_settings.SiteUrl);

        return $"""
            <!DOCTYPE html>
            <html lang="he" dir="rtl">
            <body style="margin:0;padding:0;background:#eef2f7;font-family:Segoe UI,Arial,sans-serif;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef2f7;padding:30px 12px;">
                <tr><td align="center">
                  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" dir="rtl"
                         style="max-width:520px;background:#ffffff;border-radius:12px;overflow:hidden;">
                    <tr>
                      <td style="background:linear-gradient(180deg,#4a90e2,#1e3a5f);background-color:#2d5a8c;padding:28px;text-align:center;color:#ffffff;">
                        <div style="font-size:22px;font-weight:600;letter-spacing:1px;">Packet Analyzer</div>
                        <div style="font-size:14px;opacity:0.85;margin-top:4px;">כלי לניתוח חבילות רשת בזמן אמת</div>
                      </td>
                    </tr>
                    <tr>
                      <td style="padding:28px;text-align:right;color:#1f2937;font-size:15px;line-height:1.7;">
                        <h1 style="font-size:20px;margin:0 0 12px;">ברוך הבא, {name}! 👋</h1>
                        <p style="margin:0 0 16px;">ההרשמה שלך ל-Packet Analyzer הושלמה בהצלחה. מעכשיו אפשר להתחבר למערכת, ללכוד פקטות ולנתח את תעבורת הרשת.</p>
                        <table role="presentation" width="100%" cellpadding="0" cellspacing="0"
                               style="background:#f3f6fa;border-radius:8px;margin:0 0 20px;">
                          <tr><td style="padding:14px 16px;font-size:14px;color:#374151;">
                            <div><strong>דוא״ל:</strong> <span dir="ltr">{address}</span></div>
                            <div><strong>תאריך הרשמה:</strong> <span dir="ltr">{date}</span></div>
                          </td></tr>
                        </table>
                        <div style="text-align:center;margin:0 0 20px;">
                          <a href="{url}" style="display:inline-block;background:#2d5a8c;color:#ffffff;text-decoration:none;padding:12px 28px;border-radius:6px;font-weight:600;">כניסה למערכת</a>
                        </div>
                        <p style="margin:0;font-size:13px;color:#6b7280;">אם לא נרשמת ל-Packet Analyzer, אפשר פשוט להתעלם מהמייל הזה.</p>
                      </td>
                    </tr>
                    <tr>
                      <td style="background:#f9fafb;padding:14px;text-align:center;font-size:12px;color:#9ca3af;">
                        המייל נשלח אוטומטית ממערכת Packet Analyzer — אין צורך להשיב.
                      </td>
                    </tr>
                  </table>
                </td></tr>
              </table>
            </body>
            </html>
            """;
    }
}
