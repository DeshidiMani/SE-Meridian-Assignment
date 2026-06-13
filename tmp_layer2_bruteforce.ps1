$k='sa_314317d66025427704e780355f802ef1aa9383680685c500107535f5723433fb'
$base='https://ca-seassessment-api-dev.happywater-190f264d.northcentralus.azurecontainerapps.io'
$h=@{Authorization="Bearer $k"}
$submitHeaders=@{Authorization="Bearer $k"; 'Content-Type'='application/json'}

function SHA256Hex([byte[]]$b){
  $sha=[System.Security.Cryptography.SHA256]::Create()
  try { return (($sha.ComputeHash($b) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function TryDecryptAes([byte[]]$bytes,[byte[]]$key,[string]$mode,[string]$padding,[byte[]]$iv){
  try {
    $aes=[System.Security.Cryptography.Aes]::Create()
    $aes.Key=$key
    $aes.Mode=[System.Security.Cryptography.CipherMode]::$mode
    $aes.Padding=[System.Security.Cryptography.PaddingMode]::$padding
    if($mode -eq 'CBC'){ $aes.IV=$iv }
    $dec=$aes.CreateDecryptor()
    return ,$dec.TransformFinalBlock($bytes,0,$bytes.Length)
  } catch {
    return $null
  }
}

# Pull full dataset in batches
$all = New-Object System.Collections.Generic.List[string]
foreach($start in @(0,100,200,300,400)){
  $end=$start+99
  $obj=((Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/dataset?batch=true&range=$start-$end" -Headers $h -Method GET).Content | ConvertFrom-Json)
  foreach($s in $obj.data){ $all.Add([string]$s) }
}

$records = New-Object System.Collections.Generic.List[byte[]]
foreach($s in $all){ $records.Add([Convert]::FromBase64String($s)) }

$keyHex='314317d66025427704e780355f802ef1aa9383680685c500107535f5723433fb'
$key=for($i=0;$i -lt $keyHex.Length;$i+=2){ [Convert]::ToByte($keyHex.Substring($i,2),16) }
$keyBytes=[byte[]]$key

$candidates = New-Object System.Collections.Generic.List[hashtable]

# identity
$concat = New-Object System.Collections.Generic.List[byte]
foreach($r in $records){ $concat.AddRange($r) }
$candidates.Add(@{name='identity'; bytes=$concat.ToArray()})

# xor repeating key
$xor = New-Object System.Collections.Generic.List[byte]
foreach($r in $records){
  for($i=0;$i -lt $r.Length;$i++){
    $xor.Add([byte]($r[$i] -bxor $keyBytes[$i % $keyBytes.Length]))
  }
}
$candidates.Add(@{name='xor_repeat_key'; bytes=$xor.ToArray()})

# per-record AES modes
$zeroIv=[byte[]](0..15|ForEach-Object{0})
foreach($pad in @('None','PKCS7')){
  $acc = New-Object System.Collections.Generic.List[byte]
  $ok=$true
  foreach($r in $records){
    $p=TryDecryptAes -bytes $r -key $keyBytes -mode 'ECB' -padding $pad -iv $zeroIv
    if($null -eq $p){ $ok=$false; break }
    $acc.AddRange($p)
  }
  if($ok){ $candidates.Add(@{name="aes_ecb_$pad"; bytes=$acc.ToArray()}) }
}

foreach($pad in @('None','PKCS7')){
  $acc = New-Object System.Collections.Generic.List[byte]
  $ok=$true
  foreach($r in $records){
    $p=TryDecryptAes -bytes $r -key $keyBytes -mode 'CBC' -padding $pad -iv $zeroIv
    if($null -eq $p){ $ok=$false; break }
    $acc.AddRange($p)
  }
  if($ok){ $candidates.Add(@{name="aes_cbc_zeroiv_$pad"; bytes=$acc.ToArray()}) }
}

# iv=first16, body rest
foreach($pad in @('None','PKCS7')){
  $acc = New-Object System.Collections.Generic.List[byte]
  $ok=$true
  foreach($r in $records){
    if($r.Length -lt 32){ $ok=$false; break }
    $iv=[byte[]]$r[0..15]
    $body=[byte[]]$r[16..($r.Length-1)]
    $p=TryDecryptAes -bytes $body -key $keyBytes -mode 'CBC' -padding $pad -iv $iv
    if($null -eq $p){ $ok=$false; break }
    $acc.AddRange($p)
  }
  if($ok){ $candidates.Add(@{name="aes_cbc_ivprefix_$pad"; bytes=$acc.ToArray()}) }
}

"CANDIDATES=" + $candidates.Count

foreach($cand in $candidates){
  $hash=SHA256Hex([byte[]]$cand.bytes)
  "trying $($cand.name) hash=$hash"
  $body=@{type='decrypted_hash'; value=$hash; notes=$cand.name} | ConvertTo-Json -Compress
  $resp=Invoke-RestMethod -Uri "$base/api/v1/submit" -Method Post -Headers $submitHeaders -Body $body
  ($resp | ConvertTo-Json -Compress)
  if($resp.correct -eq $true){
    "FOUND_CORRECT_DECRYPTED_HASH=$hash via $($cand.name)"
    break
  }
}
