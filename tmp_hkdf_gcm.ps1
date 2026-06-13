$api='sa_314317d66025427704e780355f802ef1aa9383680685c500107535f5723433fb'
$base='https://ca-seassessment-api-dev.happywater-190f264d.northcentralus.azurecontainerapps.io'
$hdr=@{Authorization="Bearer $api"}
$submitHeaders=@{Authorization="Bearer $api"; 'Content-Type'='application/json'}

function HexToBytes([string]$hex){ $out=New-Object System.Collections.Generic.List[byte]; for($i=0;$i -lt $hex.Length;$i+=2){ $out.Add([Convert]::ToByte($hex.Substring($i,2),16)) }; return $out.ToArray() }
function SHA256Hex([byte[]]$b){ $sha=[System.Security.Cryptography.SHA256]::Create(); try{ (($sha.ComputeHash($b)|%{$_.ToString('x2')}) -join '') } finally { $sha.Dispose() } }
function HmacSha256([byte[]]$key,[byte[]]$data){ $h=[System.Security.Cryptography.HMACSHA256]::new($key); try{ return $h.ComputeHash($data) } finally { $h.Dispose() } }
function HKDF([byte[]]$ikm,[byte[]]$salt,[byte[]]$info,[int]$len){
  if($null -eq $salt){ $salt=[byte[]](0..31|%{0}) }
  $prk = HmacSha256 $salt $ikm
  $okm=New-Object System.Collections.Generic.List[byte]
  $t=[byte[]]@()
  $counter=1
  while($okm.Count -lt $len){
    $inp=New-Object System.Collections.Generic.List[byte]
    $inp.AddRange($t)
    if($info){ $inp.AddRange($info) }
    $inp.Add([byte]$counter)
    $t=HmacSha256 $prk ($inp.ToArray())
    $okm.AddRange($t)
    $counter++
  }
  return [byte[]]$okm.ToArray()[0..($len-1)]
}
function PrintableRatio([byte[]]$b){ if($b.Length -eq 0){ return 0.0 }; $p=($b|?{$_ -ge 32 -and $_ -le 126}).Count; return [math]::Round($p/$b.Length,3) }
function TryGcm([byte[]]$rec,[byte[]]$key,[string]$layout){
  try{
    $nonce=$null; $tag=$null; $cipher=$null
    switch($layout){
      'n12_c_t16' { if($rec.Length -lt 29){ return $null }; $nonce=[byte[]]$rec[0..11]; $tag=[byte[]]$rec[($rec.Length-16)..($rec.Length-1)]; $cipher=[byte[]]$rec[12..($rec.Length-17)] }
      'n12_t16_c' { if($rec.Length -lt 29){ return $null }; $nonce=[byte[]]$rec[0..11]; $tag=[byte[]]$rec[12..27]; $cipher=[byte[]]$rec[28..($rec.Length-1)] }
      'c_t16_n12' { if($rec.Length -lt 29){ return $null }; $nonce=[byte[]]$rec[($rec.Length-12)..($rec.Length-1)]; $tag=[byte[]]$rec[($rec.Length-28)..($rec.Length-13)]; $cipher=[byte[]]$rec[0..($rec.Length-29)] }
      't16_n12_c' { if($rec.Length -lt 29){ return $null }; $tag=[byte[]]$rec[0..15]; $nonce=[byte[]]$rec[16..27]; $cipher=[byte[]]$rec[28..($rec.Length-1)] }
      default { return $null }
    }
    $plain=New-Object byte[] $cipher.Length
    $gcm=[System.Security.Cryptography.AesGcm]::new($key)
    try { $gcm.Decrypt($nonce,$cipher,$tag,$plain,$null) } finally { $gcm.Dispose() }
    return $plain
  } catch { return $null }
}

# Pull full dataset
$records = New-Object System.Collections.Generic.List[byte[]]
foreach($r in @('0-99','100-199','200-299','300-399','400-499')){
  $o=((Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/dataset?batch=true&range=$r" -Headers $hdr -Method GET).Content|ConvertFrom-Json)
  foreach($s in $o.data){ $records.Add([Convert]::FromBase64String($s)) }
}

$stats=((Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/stats" -Headers $hdr -Method GET).Content|ConvertFrom-Json)
$dsResp=Invoke-WebRequest -UseBasicParsing -Uri "$base/api/v1/dataset?page=1" -Headers $hdr -Method GET
$etag=''
if($dsResp.Headers['ETag'] -match '([0-9a-fA-F]{64})'){ $etag=$matches[1] }
$contentHash='3b9173ef7e70d9683127e0b02445c7a461dd33dc49bc20bbf44ce9d76ff00c09'

$ikms=@(
  [System.Text.Encoding]::UTF8.GetBytes($api),
  [System.Text.Encoding]::UTF8.GetBytes($api.Substring(3)),
  (HexToBytes $api.Substring(3))
)

$salts=@(
  $null,
  [System.Text.Encoding]::UTF8.GetBytes($contentHash),
  (HexToBytes $contentHash),
  [System.Text.Encoding]::UTF8.GetBytes($etag),
  $(if($etag){HexToBytes $etag}else{[byte[]]@()}),
  [System.Text.Encoding]::UTF8.GetBytes($stats.assessment_started_at),
  [System.Text.Encoding]::UTF8.GetBytes($stats.assessment_expires_at)
)

$infos=@('','dataset','records','layer2','decryption','assessment','se-assessment','happywater','api/v1/dataset','content_hash')
$layouts=@('n12_c_t16','n12_t16_c','c_t16_n12','t16_n12_c')

$candidates=New-Object System.Collections.Generic.List[hashtable]
foreach($ikm in $ikms){
  foreach($salt in $salts){
    foreach($infoStr in $infos){
      $info=[System.Text.Encoding]::UTF8.GetBytes($infoStr)
      $key=HKDF -ikm $ikm -salt $salt -info $info -len 32
      foreach($layout in $layouts){
        $ok=$true
        $acc=New-Object System.Collections.Generic.List[byte]
        $ratios=New-Object System.Collections.Generic.List[double]
        for($i=0;$i -lt [Math]::Min(12,$records.Count);$i++){
          $p=TryGcm -rec $records[$i] -key $key -layout $layout
          if($null -eq $p){ $ok=$false; break }
          $ratios.Add((PrintableRatio $p))
          $acc.AddRange($p)
        }
        if($ok){
          $avg=[math]::Round((($ratios|Measure-Object -Average).Average),3)
          $candidates.Add(@{ikmLen=$ikm.Length; info=$infoStr; layout=$layout; avgPrintable=$avg; key=$key})
        }
      }
    }
  }
}

"GCM_SUCCESS_COMBOS=" + $candidates.Count
$candidates = $candidates | Sort-Object -Property avgPrintable -Descending
$candidates | Select-Object -First 12 | ForEach-Object { "combo ikm=$($_.ikmLen) info='$($_.info)' layout=$($_.layout) avgPrintable=$($_.avgPrintable)" }

$seen=@{}
$submitted=0
foreach($c in ($candidates | Select-Object -First 20)){
  $plainAll=New-Object System.Collections.Generic.List[byte]
  $ok=$true
  foreach($rec in $records){
    $p=TryGcm -rec $rec -key ([byte[]]$c.key) -layout $c.layout
    if($null -eq $p){ $ok=$false; break }
    $plainAll.AddRange($p)
  }
  if(-not $ok){ continue }
  $hash=SHA256Hex([byte[]]$plainAll.ToArray())
  if($seen.ContainsKey($hash)){ continue }
  $seen[$hash]=$true
  "submit-candidate hash=$hash info='$($c.info)' layout=$($c.layout)"
  $body=@{type='decrypted_hash'; value=$hash; notes=("hkdf-gcm info="+$c.info+" layout="+$c.layout)}|ConvertTo-Json -Compress
  $resp=Invoke-RestMethod -Uri "$base/api/v1/submit" -Method Post -Headers $submitHeaders -Body $body
  ($resp | ConvertTo-Json -Compress)
  $submitted++
  if($resp.correct -eq $true){ "FOUND_DECRYPTED_HASH=$hash"; break }
  if($submitted -ge 10){ break }
}
