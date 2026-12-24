param([string]$Configuration = "Release", [string]$OutputDirectory = "")
$ErrorActionPreference = "Stop"
$dotnet = Join-Path $PSScriptRoot "..\.tools\dotnet\dotnet.exe"
$project = Join-Path $PSScriptRoot "..\src\ResourceManager.App\ResourceManager.App.csproj"
$artifactRoot = if ($OutputDirectory) { $OutputDirectory } else { Join-Path $PSScriptRoot "..\artifacts\portable" }
foreach ($runtime in @("win-x64", "win-arm64")) {
    $output = Join-Path $artifactRoot $runtime
    # ReadyToRun precompiles the app so launch spends less CPU; the restore fetches its compiler from nuget.org once.
    & $dotnet publish $project -c $Configuration -r $runtime --self-contained true -m:1 -o $output `
        -p:UseSharedCompilation=false -p:PublishReadyToRun=true -p:PublishSingleFile=false -p:DebugType=None -p:DebugSymbols=false
    if ($LASTEXITCODE -ne 0) { throw "Publish failed for $runtime" }
    # Data holds the history and preferences of whoever ran the app from this folder; the app recreates it, so never ship it.
    $files = Get-ChildItem -LiteralPath $output -Force | Where-Object Name -ne "Data"
    Compress-Archive -LiteralPath $files.FullName -DestinationPath (Join-Path $artifactRoot "ResourceManager-$runtime.zip") -Force
}
