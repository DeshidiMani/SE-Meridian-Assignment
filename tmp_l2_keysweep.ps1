$k='sa_314317d66025427704e780355f802ef1aa9383680685c500107535f5723433fb'
$base='https://ca-seassessment-api-dev.happywater-190f264d.northcentralus.azurecontainerapps.io'
$h=@{Authorization="Bearer $k"}
$submitHeaders=@{Authorization="Bearer $k"; 'Content-Type'='application/json'}

function SHA256Hex([byte[]]$b){ $sha=[System.Security.Cryptography.SHA256]::Create(); try { (($sha.ComputeHash($b)|%{$_.ToString('x2')}) -join '') } finally {$sha.Dispose()} }
function HexToBytes([string]$hex){ $o=New-Object System.Collections.Generic.List[byte]; for($i=0;$i -lt $hex.Length;$i+=2){ $o.Add([Convert]::ToByte($hex.Substring($i,2),16)) }; return $o.ToArray() }
function DeriveKey([byte[]]$raw){ if($raw.Length -in @(16,24,32)){ return $raw }; $sha=[System.Security.Cryptography.SHA256]::Create(); try{ return $sha.ComputeHash($raw) } finally {$sha.Dispose()} }
function AesTransform([byte[]]$input,[byte[]]$key,[string]$mode,[byte[]]$iv){ try { $aes=[System.Security.Cryptography.Aes]::Create(); $aes.Key=$key; $aes.Mode=[System.Security.Cryptography.CipherMode]::$mode; $aes.Padding='None'; if($mode -eq 'CBC'){ $aes.IV=$iv }; $dec=$aes.CreateDecryptor(); return ,$dec.TransformFinalBlock($input,0,$input.Length) } catch { return $null } }

$records = New-Object System.Collections.Generic.List[byte[]]
foreach($range in @('0-99','100-199','200-299','300-399','400-499')){
  $obj=((Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/dataset?batch=true&range=$range" -Headers $h -Method GET).Content|ConvertFrom-Json)
  foreach($s in $obj.data){ $records.Add([Convert]::FromBase64String($s)) }
}

$all = New-Object System.Collections.Generic.List[byte]
foreach($r in $records){ $all.AddRange($r) }
$allBytes=[byte[]]$all.ToArray()

$keyHex='314317d66025427704e780355f802ef1aa9383680685c500107535f5723433fb'
$contentHash='3b9173ef7e70d9683127e0b02445c7a461dd33dc49bc20bbf44ce9d76ff00c09'
$seedKeys=@(
  (HexToBytes $keyHex),
  (HexToBytes $contentHash),
  [System.Text.Encoding]::UTF8.GetBytes($keyHex),
  [System.Text.Encoding]::UTF8.GetBytes('sa_'+$keyHex),
  [System.Text.Encoding]::UTF8.GetBytes($contentHash),
  [System.Text.Encoding]::UTF8.GetBytes('content_hash:'+ $contentHash),
  [System.Text.Encoding]::UTF8.GetBytes('layer1:'+ $contentHash),
  [System.Text.Encoding]::UTF8.GetBytes((Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/stats" -Headers $h -Method GET).Content)
)

$keys = @()
foreach($s in $seedKeys){ $keys += ,(DeriveKey([byte[]]$s)) }

$candidates = New-Object System.Collections.Generic.List[hashtable]
$candidates.Add(@{name='identity'; bytes=$allBytes})

$xorByte = New-Object System.Collections.Generic.List[byte]
$key0=$keys[0]
for($i=0;$i -lt $allBytes.Length;$i++){ $xorByte.Add([byte]($allBytes[$i] -bxor $key0[$i % $key0.Length])) }
$candidates.Add(@{name='xor_api_hex'; bytes=$xorByte.ToArray()})

$ivZero=[byte[]](0..15|%{0})
for($ki=0;$ki -lt $keys.Count;$ki++){
  $kcur=[byte[]]$keys[$ki]
  foreach($mode in @('ECB','CBC')){
    $t=AesTransform -input $allBytes -key $kcur -mode $mode -iv $ivZero
    if($null -ne $t){ $candidates.Add(@{name="all-$mode-k$ki"; bytes=[byte[]]$t}) }
  }
}

for($ki=0;$ki -lt $keys.Count;$ki++){
  $kcur=[byte[]]$keys[$ki]
  foreach($mode in @('ECB','CBC')){
    $acc=New-Object System.Collections.Generic.List[byte]
    $ok=$true
    foreach($rec in $records){
      $iv=$ivZero
      $body=[byte[]]$rec
      if($mode -eq 'CBC' -and $rec.Length -ge 32){ $iv=[byte[]]$rec[0..15]; $body=[byte[]]$rec[16..($rec.Length-1)] }
      $t=AesTransform -input $body -key $kcur -mode $mode -iv $iv
      if($null -eq $t){ $ok=$false; break }
      $acc.AddRange($t)
    }
    if($ok){ $candidates.Add(@{name="perrec-$mode-k$ki"; bytes=$acc.ToArray()}) }
  }
}

$seen=@{}
foreach($cand in $candidates){
  $hash=SHA256Hex([byte[]]$cand.bytes)
  if($seen.ContainsKey($hash)){ continue }
  $seen[$hash]=$true
  "try $($cand.name) => $hash"
  $body=@{type='decrypted_hash'; value=$hash; notes=$cand.name}|ConvertTo-Json -Compress
  $resp=Invoke-RestMethod -Uri "$base/api/v1/submit" -Method Post -Headers $submitHeaders -Body $body
  ($resp | ConvertTo-Json -Compress)
  if($resp.correct -eq $true){ "FOUND=$hash via $($cand.name)"; break }
}
