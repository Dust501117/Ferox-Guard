# Tiny web server for the Ferox Guard test site. Needs only Windows PowerShell. Serves only the files in this folder.
$root = $PSScriptRoot
$types = @{ '.html'='text/html'; '.png'='image/png'; '.zip'='application/zip' }
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add('http://localhost:8765/')
$listener.Start()
Write-Host 'Ferox Guard test site is running. Open Chrome and go to:  http://localhost:8765/'
Write-Host 'Close this window to stop it.'
while ($listener.IsListening) {
  $ctx = $listener.GetContext()
  $name = [IO.Path]::GetFileName($ctx.Request.Url.LocalPath)
  if ([string]::IsNullOrEmpty($name)) { $name = 'index.html' }
  $file = Join-Path $root $name
  $ext = [IO.Path]::GetExtension($name).ToLower()
  if ((Test-Path $file -PathType Leaf) -and $types.ContainsKey($ext)) {
    $bytes = [IO.File]::ReadAllBytes($file)
    $ctx.Response.ContentType = $types[$ext]
    if ($ext -ne '.html') { $ctx.Response.AddHeader('Content-Disposition', "attachment; filename=`"$name`"") }
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
  } else { $ctx.Response.StatusCode = 404 }
  $ctx.Response.Close()
  Write-Host ("{0}  {1}" -f (Get-Date -Format 'HH:mm:ss'), $ctx.Request.Url.LocalPath)
}
