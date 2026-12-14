using System.Text.Json;
using PingTunnel.Core.Models;

namespace PingTunnel.Core.Storage;

public sealed class ProfileStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _baseDir;
    private readonly string _profilesPath;
    private readonly string _settingsPath;
    private readonly string _recoveryPath;

    public ProfileStore(string? baseDirectory = null)
    {
        _baseDir = baseDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "PingTunnelClient");
        Directory.CreateDirectory(_baseDir);
        _profilesPath = Path.Combine(_baseDir, "profiles.json");
        _settingsPath = Path.Combine(_baseDir, "settings.json");
        _recoveryPath = Path.Combine(_baseDir, "recovery.json");
    }

    public string BaseDirectory => _baseDir;

    public List<TunnelProfile> LoadProfiles()
    {
        if (!File.Exists(_profilesPath)) return [];
        try { return JsonSerializer.Deserialize<List<TunnelProfile>>(File.ReadAllText(_profilesPath), JsonOptions) ?? []; }
        catch { return []; }
    }

    public void SaveProfiles(IEnumerable<TunnelProfile> profiles) =>
        WriteAtomic(_profilesPath, JsonSerializer.Serialize(profiles.ToList(), JsonOptions));

    public AppSettings LoadSettings()
    {
        if (!File.Exists(_settingsPath)) return new AppSettings();
        try { return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_settingsPath), JsonOptions) ?? new AppSettings(); }
        catch { return new AppSettings(); }
    }

    public void SaveSettings(AppSettings settings) =>
        WriteAtomic(_settingsPath, JsonSerializer.Serialize(settings, JsonOptions));

    public RecoveryState? LoadRecoveryState()
    {
        if (!File.Exists(_recoveryPath)) return null;
        try { return JsonSerializer.Deserialize<RecoveryState>(File.ReadAllText(_recoveryPath), JsonOptions); }
        catch { return null; }
    }

    public void SaveRecoveryState(RecoveryState state) =>
        WriteAtomic(_recoveryPath, JsonSerializer.Serialize(state, JsonOptions));

    public void ClearRecoveryState()
    {
        try { if (File.Exists(_recoveryPath)) File.Delete(_recoveryPath); } catch { }
    }

    private static void WriteAtomic(string path, string content)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, content);
        File.Move(tmp, path, overwrite: true);
    }
}
