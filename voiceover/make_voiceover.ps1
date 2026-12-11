# Makes one WAV voice clip per section of narration.txt, using the
# text-to-speech voices built into Windows. No internet needed.
# Run it by double-clicking MAKE_VOICEOVER.bat (in the same folder).
Add-Type -AssemblyName System.Speech
$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $here 'narration.txt'
$outDir = Join-Path $here 'voiceover'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$synth  = New-Object System.Speech.Synthesis.SpeechSynthesizer
$voices = $synth.GetInstalledVoices() | Where-Object { $_.Enabled } | ForEach-Object { $_.VoiceInfo }
Write-Host "Voices on this PC:"; $voices | ForEach-Object { Write-Host "  - $($_.Name) ($($_.Culture))" }

# Prefer an Indian-English voice, then a female US/UK voice, then anything.
$pick = $voices | Where-Object { $_.Culture.Name -eq 'en-IN' } | Select-Object -First 1
if (-not $pick) { $pick = $voices | Where-Object { $_.Name -match 'Zira|Hazel|Susan' } | Select-Object -First 1 }
if (-not $pick) { $pick = $voices | Select-Object -First 1 }
$synth.SelectVoice($pick.Name)
$synth.Rate = -1      # -10 (slow) .. 10 (fast). -1 = calm presentation pace
$synth.Volume = 100
Write-Host "`nUsing voice: $($pick.Name)`n"

$name = $null; $text = New-Object System.Text.StringBuilder
function Save-Clip {
  if ($script:name -and $script:text.Length -gt 0) {
    $file = Join-Path $outDir ($script:name + '.wav')
    $synth.SetOutputToWaveFile($file)
    $synth.Speak($script:text.ToString().Trim())
    $synth.SetOutputToNull()
    Write-Host "  saved $file"
  }
}
foreach ($line in Get-Content -Path $script -Encoding UTF8) {
  if ($line -match '^===\s*(\S+)') { Save-Clip; $name = $Matches[1]; $text.Clear() | Out-Null; continue }
  if ($line.StartsWith('#') -or -not $name) { continue }
  [void]$text.AppendLine($line)
}
Save-Clip
$synth.Dispose()
Write-Host "`nDone. Your clips are in: $outDir"
