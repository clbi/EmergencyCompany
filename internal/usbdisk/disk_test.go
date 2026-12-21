package usbdisk

import "testing"

func TestParseLsblk(t *testing.T) {
	in := `{"blockdevices":[
 {"name":"nvme0n1","path":"/dev/nvme0n1","size":512110190592,"tran":"nvme","rm":false,"hotplug":false,"model":"Samsung","type":"disk","ro":false,"mountpoint":null,
  "children":[{"name":"nvme0n1p2","path":"/dev/nvme0n1p2","size":1,"tran":null,"rm":false,"hotplug":false,"model":null,"type":"part","ro":false,"mountpoint":"/"}]},
 {"name":"sda","path":"/dev/sda","size":31037849600,"tran":"usb","rm":true,"hotplug":true,"model":"SanDisk Ultra","type":"disk","ro":false,"mountpoint":null,
  "children":[{"name":"sda1","path":"/dev/sda1","size":1,"type":"part","mountpoint":"/media/claes/USB"}]},
 {"name":"sdb","size":"16000000000","tran":"usb","rm":"1","hotplug":"1","model":"Kingston","type":"disk","ro":"0","mountpoint":null},
 {"name":"sdc","path":"/dev/sdc","size":16000000000,"tran":"usb","rm":true,"type":"disk","ro":false,"mountpoint":null,
  "children":[{"name":"sdc1","type":"part","mountpoint":"/boot"}]},
 {"name":"sr0","path":"/dev/sr0","size":1000,"tran":"usb","rm":true,"type":"rom","ro":false},
 {"name":"loop0","path":"/dev/loop0","size":1000,"tran":null,"rm":false,"type":"loop","ro":true}
]}`
	d, err := ParseLsblk([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 2 || d[0].Path != "/dev/sda" || d[1].Path != "/dev/sdb" || d[1].Size != 16000000000 || d[0].Model != "SanDisk Ultra" {
		t.Fatalf("wrong disks: %+v", d)
	}
	m, err := LsblkMounts([]byte(in))
	if err != nil || len(m) != 3 {
		t.Fatalf("monteringar: %v %v", m, err)
	}
}

func TestParseWindows(t *testing.T) {
	in := `[{"Number":0,"FriendlyName":"NVMe","Size":512110190592,"BusType":"NVMe","IsSystem":true,"IsBoot":true,"IsReadOnly":false},
{"Number":2,"FriendlyName":"SanDisk Cruzer","Size":31037849600,"BusType":"USB","IsSystem":false,"IsBoot":false,"IsReadOnly":false},
{"Number":3,"FriendlyName":"Låst","Size":1000,"BusType":"USB","IsSystem":false,"IsBoot":false,"IsReadOnly":true}]`
	d, err := ParseWindows([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 1 || d[0].ID != "2" || d[0].Path != `\\.\PhysicalDrive2` {
		t.Fatalf("wrong disks: %+v", d)
	}
	d, err = ParseWindows([]byte(`{"Number":1,"FriendlyName":"X","Size":8000000000,"BusType":7,"IsSystem":false,"IsBoot":false,"IsReadOnly":false}`))
	if err != nil || len(d) != 1 {
		t.Fatalf("one object: %+v %v", d, err)
	}
	if d, _ := ParseWindows(nil); len(d) != 0 {
		t.Fatal("tomt")
	}
}

const diskutilList = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AllDisks</key>
	<array><string>disk4</string><string>disk4s1</string></array>
	<key>AllDisksAndPartitions</key>
	<array><dict><key>Content</key><string>GUID_partition_scheme</string><key>Size</key><integer>31037849600</integer></dict></array>
	<key>VolumesFromDisks</key><array/>
	<key>WholeDisks</key>
	<array><string>disk5</string><string>disk4</string></array>
</dict>
</plist>`

const diskutilInfo = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>DeviceIdentifier</key><string>disk4</string>
	<key>Internal</key><false/>
	<key>MediaName</key><string>SanDisk Ultra</string>
	<key>Removable</key><true/>
	<key>Size</key><integer>31037849600</integer>
	<key>TotalSize</key><integer>31037849600</integer>
	<key>VirtualOrPhysical</key><string>Physical</string>
	<key>WholeDisk</key><true/>
	<key>WritableMedia</key><true/>
	<key>Ratio</key><real>1.5</real>
</dict>
</plist>`

func TestDiskutil(t *testing.T) {
	l, err := ParseDiskutilList([]byte(diskutilList))
	if err != nil || len(l) != 2 || l[0] != "disk4" {
		t.Fatalf("list: %v %v", l, err)
	}
	d, ok, err := ParseDiskutilInfo([]byte(diskutilInfo))
	if err != nil || !ok || d.Path != "/dev/rdisk4" || d.Size != 31037849600 || d.Model != "SanDisk Ultra" {
		t.Fatalf("info: %+v %v %v", d, ok, err)
	}
	if _, ok, _ := ParseDiskutilInfo([]byte(`<plist><dict><key>DeviceIdentifier</key><string>disk0</string><key>Internal</key><true/><key>WholeDisk</key><true/><key>TotalSize</key><integer>5</integer></dict></plist>`)); ok {
		t.Fatal("internal disk accepted")
	}
}
