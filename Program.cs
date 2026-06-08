using OtpNet;
using QRCoder;

var builder = WebApplication.CreateBuilder(args);


var app = builder.Build();


var issuer = "ArafatTotpDemo";
var account = "arafat@example.com";

var secret = KeyGeneration.GenerateRandomKey(20);

var secretBase32 = Base32Encoding.ToString(secret);

app.MapGet ("/totp/setup", ()=>
{
    var otpUri = new OtpUri(
        OtpType.Totp,
        secret,
        account,
        issuer,
        OtpHashMode.Sha1,
        digits:6,
        period: 30
    ).ToString();

    using var qrGenerator = new QRCodeGenerator();
    using var qrCodeData = qrGenerator.CreateQrCode(otpUri, QRCodeGenerator.ECCLevel.Q);
    var qrCode = new PngByteQRCode(qrCodeData);
    var qrBytes = qrCode.GetGraphic(20);

     var qrBase64 = Convert.ToBase64String(qrBytes);

    var html = $"""
    <html>
    <body>
        <h2>Scan this QR Code</h2>

        <img src="data:image/png;base64,{qrBase64}" />

        <h3>Manual Setup</h3>
        <p><strong>Secret:</strong> {secretBase32}</p>
        <p><strong>OTP URI:</strong> {otpUri}</p>
    </body>
    </html>
    """;

    return Results.Content(html, "text/html");
});

app.MapPost("/totp/verify", (VerifyTotpRequest request) =>
{
    var secretBytes = Base32Encoding.ToBytes(request.Secret);
    var totp = new Totp(secretBytes);

    var isValid = totp.VerifyTotp(
        request.Code,
        out long timeStepMatched,
        new VerificationWindow(previous: 1, future: 1)
    );

    return Results.Json(new
    {
        IsValid = isValid,
        TimeStepMatched = isValid ? timeStepMatched : (long?)null
    });
});

app.Run();


record VerifyTotpRequest(string Secret, string Code);
