package backup

func Backup() {
	// 1. get sha and zip: folder sot and sqlite
	// 2. save to backup folder
	// 3. store to sqlite for backup
}

func Get() {
	// get data from sqlite for backup
}

func Restore() {
	// 1. copy to temp folder first
	// 2. simulate to user
	// 3. if checked -> replace sot file
}

func Download() {
	// 1. get data from sqlite for backup
	// 2. prepare file that contain keypair
	// 3. get zip file and add that file to zip
	// 4. change to encrypted zip
	// 5. get encrypted zip and sha value
}

func Upload() {
	// 1. decrypt zip
	// 2. verify based on sha value
	// 3. delete keypair file from zip
	// 4. store file and data
	// 5. get keypair
}
