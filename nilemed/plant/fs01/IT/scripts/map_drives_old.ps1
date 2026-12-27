# Maps the department drives. Replaced by group policy in 2025, kept for the warehouse PCs.
# J. Salem, 2024-05-19
$user = "NILEMED\adm_deploy"
$pass = ConvertTo-SecureString "Dep10y!Nile24" -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($user, $pass)

New-PSDrive -Name "S" -PSProvider FileSystem -Root "\\fs01\Sales" -Credential $cred -Persist
New-PSDrive -Name "W" -PSProvider FileSystem -Root "\\fs01\Warehouse" -Credential $cred -Persist
