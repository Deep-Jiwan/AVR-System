# Multi-LLM Pipeline Runner
# This script runs the vulnerability fix pipeline sequentially for multiple LLM models

param(
    [switch]$TestMode = $false  # If true, only runs with minimax for testing
)

$ErrorActionPreference = "Stop"

# Configuration
$configPath = "llm/config.json"
$configBackupPath = "llm/config.json.backup"
$repoPath = "context_builder/repo"
$pipelineScript = "llm/fix_pipeline.py"
$resultsScript = "reports/report_analysis/generate_run_results.py"

# Models to test
$allModels = @(
    "qwen/qwen3.5-flash-02-23",
    "moonshotai/kimi-k2.5",
    "minimax/minimax-m2.5",
    "z-ai/glm-5"
)

# Use only minimax for test mode
$models = if ($TestMode) { 
    @("minimax/minimax-m2.5") 
} else { 
    $allModels 
}

Write-Host "`n══════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "  MULTI-LLM VULNERABILITY FIX PIPELINE" -ForegroundColor Cyan
Write-Host "══════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
if ($TestMode) {
    Write-Host "  MODE: TEST (minimax only)" -ForegroundColor Yellow
} else {
    Write-Host "  MODE: FULL ($($models.Count) models)" -ForegroundColor Green
}
Write-Host "══════════════════════════════════════════════════════════════════════`n" -ForegroundColor Cyan

# Backup original config
Write-Host "[SETUP] Backing up original config..." -ForegroundColor Yellow
Copy-Item $configPath $configBackupPath -Force
Write-Host "✓ Config backed up to: $configBackupPath`n" -ForegroundColor Green

$totalModels = $models.Count
$currentModelNum = 0

try {
    foreach ($model in $models) {
        $currentModelNum++
        
        Write-Host "`n╔══════════════════════════════════════════════════════════════════════╗" -ForegroundColor Magenta
        Write-Host "║  MODEL $currentModelNum/$totalModels`: $model" -ForegroundColor Magenta
        Write-Host "╚══════════════════════════════════════════════════════════════════════╝`n" -ForegroundColor Magenta
        
        # Step 1: Update config.json with current model
        Write-Host "[STEP 1] Updating config.json with model: $model" -ForegroundColor Yellow
        $config = Get-Content $configPath -Raw | ConvertFrom-Json
        $config.llm.model = $model
        $config | ConvertTo-Json -Depth 10 | Set-Content $configPath -Encoding UTF8
        Write-Host "✓ Config updated" -ForegroundColor Green
        
        Start-Sleep -Seconds 2
        
        # Step 2: Delete repo folder if exists
        Write-Host "`n[STEP 2] Cleaning up repo folder..." -ForegroundColor Yellow
        if (Test-Path $repoPath) {
            Remove-Item $repoPath -Recurse -Force
            Write-Host "✓ Deleted: $repoPath" -ForegroundColor Green
        } else {
            Write-Host "○ Repo folder doesn't exist, skipping" -ForegroundColor Gray
        }
        
        Start-Sleep -Seconds 2
        
        # Step 3: Run the pipeline
        Write-Host "`n[STEP 3] Running vulnerability fix pipeline..." -ForegroundColor Yellow
        Write-Host "─────────────────────────────────────────────────────────────────────" -ForegroundColor Gray
        
        $startTime = Get-Date
        python $pipelineScript
        $endTime = Get-Date
        $duration = ($endTime - $startTime).TotalMinutes
        
        if ($LASTEXITCODE -eq 0) {
            Write-Host "─────────────────────────────────────────────────────────────────────" -ForegroundColor Gray
            Write-Host "✓ Pipeline completed successfully" -ForegroundColor Green
            Write-Host "  Duration: $([math]::Round($duration, 2)) minutes" -ForegroundColor Cyan
        } else {
            Write-Host "✗ Pipeline failed with exit code: $LASTEXITCODE" -ForegroundColor Red
            throw "Pipeline execution failed for model: $model"
        }
        
        # Wait before next model (skip for last model)
        if ($currentModelNum -lt $totalModels) {
            Write-Host "`n[COOLDOWN] Waiting 10 seconds before next model..." -ForegroundColor Yellow
            Start-Sleep -Seconds 10
        }
    }
    
    # Step 4: Generate consolidated results
    Write-Host "`n`n╔══════════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "║  GENERATING CONSOLIDATED RESULTS" -ForegroundColor Cyan
    Write-Host "╚══════════════════════════════════════════════════════════════════════╝`n" -ForegroundColor Cyan
    
    Start-Sleep -Seconds 2
    
    Write-Host "[FINAL STEP] Running results extraction script..." -ForegroundColor Yellow
    python $resultsScript
    
    if ($LASTEXITCODE -eq 0) {
        Write-Host "`n✓ Results extraction completed successfully" -ForegroundColor Green
    } else {
        Write-Host "`n✗ Results extraction failed with exit code: $LASTEXITCODE" -ForegroundColor Red
    }
    
} finally {
    # Restore original config
    Write-Host "`n[CLEANUP] Restoring original config..." -ForegroundColor Yellow
    Copy-Item $configBackupPath $configPath -Force
    Remove-Item $configBackupPath -Force
    Write-Host "✓ Original config restored`n" -ForegroundColor Green
}

Write-Host "`n══════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "  ALL OPERATIONS COMPLETED" -ForegroundColor Cyan
Write-Host "══════════════════════════════════════════════════════════════════════`n" -ForegroundColor Cyan
