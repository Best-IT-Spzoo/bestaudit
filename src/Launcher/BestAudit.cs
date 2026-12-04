// BestAudit.exe - program uruchamiajacy BestAudit (Best-IT). Jeden podpisany plik zamiast ZIP + Uruchom.bat:
// Windows pokazuje wydawce (Best-IT), a nie "Wydawca: nieznany", i nie trzeba niczego wypakowywac.
// W srodku jest podpisany BestAudit.ps1 (zasob). Program zapisuje go do folderu tymczasowego i uruchamia
// Windows PowerShell tak samo, jak robil to Uruchom.bat. Bez parametrow: okno; z parametrami: przekazuje je skryptowi,
// np. BestAudit.exe -Action Install -Days 5 -Yes. Kompilacja: Build.ps1 (csc z .NET Framework 4, wbudowany w Windows).
// O uprawnienia administratora prosi sam exe, wiec okno Windows (UAC) pokazuje wydawce Best-IT, a nie PowerShell.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;

static class Program
{
    const string Phone = "+48 61 679 16 00";

    static int Main()
    {
        string args = ArgsFromCommandLine(Environment.CommandLine);
        bool doubleClick = args.Length == 0;
        bool window = doubleClick || args.StartsWith("-Action Gui", StringComparison.OrdinalIgnoreCase);
        string self = Assembly.GetExecutingAssembly().Location;
        try
        {
            if (doubleClick && !IsAdmin()) return Elevate(self);
            string script = ExtractScript();
            string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
            var psi = new ProcessStartInfo(ps, "-NoProfile -ExecutionPolicy Bypass -File \"" + script + "\" " + (doubleClick ? "-Action Gui" : args) + " -Launcher \"" + self + "\"");
            psi.UseShellExecute = false;   // ta sama konsola: menu tekstowe na Server Core i wyniki -Action Status
            using (var p = Process.Start(psi))
            {
                // Ze skrotu na pulpicie exe dziala z C:\ProgramData\BestAudit - nie czeka, zeby Odinstaluj mogl go usunac.
                string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BestAudit");
                if (doubleClick && string.Equals(Path.GetDirectoryName(self), installed, StringComparison.OrdinalIgnoreCase)) return 0;
                p.WaitForExit();
                if (p.ExitCode != 0 && window) Fail(null);
                return p.ExitCode;
            }
        }
        catch (Exception e)
        {
            if (window) Fail(e.Message); else Console.Error.WriteLine("BLAD: " + e.Message);
            return 1;
        }
    }

    static bool IsAdmin()
    {
        return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    }

    // Ten sam exe jeszcze raz, z uprawnieniami. Pulpit osoby, ktora kliknela, idzie dalej (-Desktop),
    // bo uprawnienia moze wpisac inne konto, a skrot ma trafic do niej.
    static int Elevate(string self)
    {
        var psi = new ProcessStartInfo(self, "-Action Gui -Desktop \"" + Environment.GetFolderPath(Environment.SpecialFolder.Desktop) + "\"");
        psi.UseShellExecute = true;
        psi.Verb = "runas";
        try { Process.Start(psi); return 0; }
        catch (Win32Exception e)
        {
            if (e.NativeErrorCode != 1223) throw;   // 1223: klikniete "Nie" w oknie Windows
            Fail("Do pomiaru potrzebne sa uprawnienia administratora. Kliknij \"Tak\" w oknie Windows albo popros informatyka.");
            return 1;
        }
    }

    // Parametry tak, jak je wpisano (cudzyslowy zostaja), bez nazwy samego programu.
    static string ArgsFromCommandLine(string cmd)
    {
        cmd = cmd.TrimStart();
        int end = cmd.StartsWith("\"") ? cmd.IndexOf('"', 1) + 1 : cmd.IndexOfAny(new[] { ' ', '\t' });
        return end <= 0 || end >= cmd.Length ? "" : cmd.Substring(end).Trim();
    }

    // Folder tymczasowy biezacego uzytkownika. Po rozpoczeciu pomiaru skrypt kopiuje sie do C:\ProgramData\BestAudit
    // (dostep tylko SYSTEM i Administratorzy) i stamtad dziala dalej, wiec ta kopia jest potrzebna tylko na start.
    static string ExtractScript()
    {
        var asm = Assembly.GetExecutingAssembly();
        string dir = Path.Combine(Path.GetTempPath(), "BestAudit-" + asm.GetName().Version.ToString(2));
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "BestAudit.ps1");
        using (var src = asm.GetManifestResourceStream("BestAudit.ps1"))
        using (var dst = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read))
            src.CopyTo(dst);
        return path;
    }

    static void Fail(string detail)
    {
        Console.WriteLine();
        if (detail != null) Console.WriteLine(" " + detail);
        Console.WriteLine(" Nie udalo sie uruchomic pomiaru. Zadzwon do Best-IT: " + Phone);
        Console.WriteLine();
        Console.WriteLine(" Nacisnij dowolny klawisz, aby zamknac.");
        try { Console.ReadKey(true); } catch (InvalidOperationException) { }
    }
}
