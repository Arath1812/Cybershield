import hashlib
import requests
import os
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich import print as rprint

load_dotenv("config/.env")
API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
console = Console()

def get_file_hash(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def scan_file(file_path):
    console.print(Panel("🛡️ CyberShield Scanner", style="bold black"))
    if not os.path.exists(file_path):
        console.print("[red]❌ File not found![/red]")
        return
    console.print(f"[yellow]🔍 Scanning: {file_path}[/yellow]")
    file_hash = get_file_hash(file_path)
    console.print(f"[cyan]🔑 File Hash: {file_hash}[/cyan]")
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": API_KEY}
    console.print("[yellow]📡 Contacting VirusTotal...[/yellow]")
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
        harmless = stats["harmless"]
        undetected = stats["undetected"]
        console.print(f"\n[bold]📊 Scan Results for: {file_path}[/bold]")
        console.print(f"[red]🚨 Malicious:  {malicious}[/red]")
        console.print(f"[yellow]⚠️  Suspicious: {suspicious}[/yellow]")
        console.print(f"[green]✅ Harmless:   {harmless}[/green]")
        console.print(f"[cyan]🔍 Undetected: {undetected}[/cyan]")
        if malicious > 0:
            console.print(Panel("⚠️ THREAT DETECTED!", style="bold red"))
        else:
            console.print(Panel("✅ File appears clean!", style="bold green"))
    elif response.status_code == 404:
        console.print("[yellow]⚠️ File not found in VirusTotal database.[/yellow]")
    else:
        console.print(f"[red]❌ Error: {response.status_code}[/red]")

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        console.print("[red]❌ Usage: python scanner.py <file_path>[/red]")
        console.print("[yellow]Example: python scanner.py testfile.txt[/yellow]")
    else:
        file_path = sys.argv[1]
        scan_file(file_path)
