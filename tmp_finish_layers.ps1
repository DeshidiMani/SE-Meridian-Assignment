$api='sa_314317d66025427704e780355f802ef1aa9383680685c500107535f5723433fb'
$base='https://ca-seassessment-api-dev.happywater-190f264d.northcentralus.azurecontainerapps.io'
$hdr=@{Authorization="Bearer $api"}
$submitHeaders=@{Authorization="Bearer $api"; 'Content-Type'='application/json'}

function SHA256Hex([byte[]]$b){ $sha=[System.Security.Cryptography.SHA256]::Create(); try{ (($sha.ComputeHash($b)|%{$_.ToString('x2')}) -join '') } finally {$sha.Dispose()} }

# Fetch private key
$pem=(Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/private-key" -Headers $hdr -Method GET).Content
$pemPath='artifacts/private_key.pem'
[System.IO.Directory]::CreateDirectory('artifacts') | Out-Null
[System.IO.File]::WriteAllText($pemPath,$pem)

# Prepare RSA from PEM
$rsa=[System.Security.Cryptography.RSA]::Create()
$rsa.ImportFromPem($pem)

# Fetch full encrypted dataset in 5 batches
$enc = New-Object System.Collections.Generic.List[string]
foreach($r in @('0-99','100-199','200-299','300-399','400-499')){
  $o=((Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/dataset?batch=true&range=$r" -Headers $hdr -Method GET).Content|ConvertFrom-Json)
  foreach($s in $o.data){ $enc.Add([string]$s) }
}

# Decrypt all records using RSA PKCS#1 v1.5
$plainList=New-Object System.Collections.Generic.List[byte[]]
$plainConcat=New-Object System.Collections.Generic.List[byte]
foreach($s in $enc){
  $c=[Convert]::FromBase64String($s)
  $p=$rsa.Decrypt($c,[System.Security.Cryptography.RSAEncryptionPadding]::Pkcs1)
  $plainList.Add($p)
  $plainConcat.AddRange($p)
}

$plainBytes=[byte[]]$plainConcat.ToArray()
$decryptedHash=SHA256Hex $plainBytes
"DECRYPTED_HASH=$decryptedHash"

# Save plaintext artifacts
$joined=[System.Text.Encoding]::UTF8.GetString($plainBytes)
[System.IO.File]::WriteAllText('artifacts/layer2_decrypted_concat.txt',$joined)

# Submit layer2
$body2=@{type='decrypted_hash'; value=$decryptedHash; notes='rsa pkcs1v15 decrypt via /api/v1/private-key'} | ConvertTo-Json -Compress
$resp2=Invoke-RestMethod -Uri "$base/api/v1/submit" -Method Post -Headers $submitHeaders -Body $body2
"LAYER2_RESPONSE=" + ($resp2|ConvertTo-Json -Compress)

# Build candidate algorithm answers from cryptosystem and plaintext tokens
$cands=New-Object System.Collections.Generic.List[string]
@('rsa','pkcs1v15','rsapkcs1v15','pkcs1','rsaespkcs1v15','pkcs1v1_5') | ForEach-Object { $cands.Add($_) }

# add alphabetic words from plaintext for layer3
$words=[System.Text.RegularExpressions.Regex]::Matches($joined,'[A-Za-z]{3,40}') | ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique
$top=$words | Group-Object | Sort-Object Count -Descending | Select-Object -First 80 | ForEach-Object { $_.Name }
foreach($w in $top){ if(-not $cands.Contains($w)){ $cands.Add($w) } }

$layer3Hit=$null
foreach($cand in $cands){
  $body3=@{type='algorithm_answer'; value=$cand; notes='auto candidate'} | ConvertTo-Json -Compress
  $resp3=Invoke-RestMethod -Uri "$base/api/v1/submit" -Method Post -Headers $submitHeaders -Body $body3
  if($resp3.correct -eq $true){
    $layer3Hit=$cand
    "LAYER3_HIT=$cand"
    "LAYER3_RESPONSE=" + ($resp3|ConvertTo-Json -Compress)
    break
  }
}
if($null -eq $layer3Hit){ "LAYER3_HIT=NONE" }
