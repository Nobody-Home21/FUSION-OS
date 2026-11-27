[CmdletBinding()]
param(
    [string]$Qemu = 'qemu-system-x86_64.exe',
    [string]$OvmfCode = 'C:\Program Files\qemu\share\edk2-x86_64-code.fd',
    [ValidateSet('UEFI','BIOS')] [string]$Firmware = 'UEFI',
    [ValidateSet('Virtio','VMware','BareMetalBaseline')] [string]$PlatformProfile = 'Virtio',
    [ValidateSet('Auto','VirtioNet','VMXNET3','E1000','E1000e','RTL8139','PCnet')]
    [string]$NetworkAdapter = 'Auto',
    [Parameter(Mandatory)] [string]$InstallerImage,
    [Parameter(Mandatory)] [string]$TargetDisk,
    [ValidateRange(512,16384)] [int]$MemoryMegabytes = 2048
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($null -eq (Get-Command $Qemu -ErrorAction SilentlyContinue)) { throw "QEMU not found: $Qemu" }
$installer = [IO.Path]::GetFullPath($InstallerImage); $target = [IO.Path]::GetFullPath($TargetDisk)
if (-not (Test-Path $installer -PathType Leaf)) { throw "Installer image not found: $installer" }
if (-not (Test-Path $target -PathType Leaf)) { throw "Target disk not found: $target" }
$args = @('-machine','q35','-m',"${MemoryMegabytes}M",'-smp','2','-cpu','qemu64,+nx,+rdrand,+rdseed','-boot','menu=on','-rtc','base=utc,clock=host')
if ($Firmware -eq 'UEFI') {
    if (-not (Test-Path $OvmfCode -PathType Leaf)) { throw "OVMF not found: $OvmfCode" }
    $args += @('-drive',"if=pflash,format=raw,readonly=on,file=$OvmfCode")
}
$args += @('-drive',"if=none,id=installmedia,format=raw,readonly=on,file=$installer",'-device','virtio-blk-pci,drive=installmedia,bootindex=1')
$args += @('-drive',"if=none,id=targetdisk,format=raw,file=$target,cache=writeback,aio=threads,werror=stop,rerror=stop")
switch ($PlatformProfile) {
  'Virtio' { $args += @('-device','virtio-blk-pci,drive=targetdisk,bootindex=2','-device','virtio-vga') }
  'VMware' { $args += @('-device','pvscsi,id=scsi0','-device','scsi-hd,drive=targetdisk,bus=scsi0.0,bootindex=2','-vga','vmware') }
  'BareMetalBaseline' { $args += @('-device','ide-hd,drive=targetdisk,bootindex=2','-vga','std','-device','qemu-xhci') }
}
# A single NIC, exactly as presented by PCI; no VMX file editing or manual
# driver switches. Choose other models only for isolated hardware matrix tests.
if ($NetworkAdapter -eq 'Auto') {
    $NetworkAdapter = switch ($PlatformProfile) {
        'Virtio' { 'VirtioNet' }
        'VMware' { 'VMXNET3' }
        default { 'E1000' }
    }
}
$nicModel = switch ($NetworkAdapter) {
    'VirtioNet' { 'virtio-net-pci' }
    'VMXNET3' { 'vmxnet3' }
    'E1000' { 'e1000' }
    'E1000e' { 'e1000e' }
    'RTL8139' { 'rtl8139' }
    'PCnet' { 'pcnet' }
    default { throw "Unsupported NIC model: $NetworkAdapter" }
}
$args += @('-device',"$nicModel,netdev=n0,mac=52:54:00:12:34:56",'-netdev','user,id=n0')
Write-Host "Installer platform profile: $Firmware / $PlatformProfile / NIC $nicModel"
Write-Host 'FUSION OS selects the matching native NIC driver automatically during PCI enumeration.' 
& $Qemu @args
if ($LASTEXITCODE -ne 0) { throw "QEMU installer run failed with exit code $LASTEXITCODE." }
