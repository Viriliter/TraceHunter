# Parallel File Creator for Test Directory
# Uses RunspacePool for maximum parallelization

param(
    [string]$BaseDir = ".\test_files"
)

$ErrorActionPreference = "SilentlyContinue"

# File creation functions as script blocks
$FileCreators = @{
    # Text file creator
    'txt' = {
        param($path, $content)
        [IO.File]::WriteAllText($path, $content)
    }

    # CSV creator
    'csv' = {
        param($path, $content)
        [IO.File]::WriteAllText($path, $content)
    }

    # JSON creator
    'json' = {
        param($path, $content)
        [IO.File]::WriteAllText($path, $content)
    }

    # XML creator
    'xml' = {
        param($path, $content)
        [IO.File]::WriteAllText($path, $content)
    }

    # INI creator
    'ini' = {
        param($path, $content)
        [IO.File]::WriteAllText($path, $content)
    }

    # HTML creator
    'html' = {
        param($path, $content)
        [IO.File]::WriteAllText($path, $content)
    }

    # Binary file with header
    'binary' = {
        param($path, $header, $sizeKB)
        $size = $sizeKB * 1024
        $padding = New-Object byte[] ($size - $header.Length)
        (New-Object Random).NextBytes($padding)
        $all = $header + $padding
        [IO.File]::WriteAllBytes($path, $all)
    }

    # Large file creator (streams for efficiency)
    'large' = {
        param($path, $header, $sizeBytes)
        $fs = [IO.File]::Create($path)
        $fs.Write($header, 0, $header.Length)
        $buffer = New-Object byte[] 1048576
        $rand = New-Object Random
        $written = $header.Length
        while ($written -lt $sizeBytes) {
            $toWrite = [Math]::Min(1048576, $sizeBytes - $written)
            if ($toWrite -lt 1048576) { $buffer = New-Object byte[] $toWrite }
            $rand.NextBytes($buffer)
            $fs.Write($buffer, 0, $toWrite)
            $written += $toWrite
        }
        $fs.Close()
    }
}

# Define all files to create
$FilesToCreate = @(
    # ===== TEXT FILES =====
    @{Type='txt'; Path="$BaseDir\Documents\Personal\diary_entry.txt"; Content="Personal Diary - December 2024`n`nToday was a productive day. I managed to finish all my pending tasks.`nThe weather has been quite nice lately.`n`nCreated: $(Get-Date)"}
    @{Type='txt'; Path="$BaseDir\Documents\Personal\shopping_list.txt"; Content="Shopping List`n============`n- Milk (2 gallons)`n- Bread`n- Eggs`n- Butter`n- Cheese`n- Apples`n- Chicken`n- Rice`n- Coffee"}
    @{Type='txt'; Path="$BaseDir\Documents\Personal\passwords_backup.txt"; Content="Password Hints (DO NOT SHARE)`n==============================`nEmail: First pet + birth year`nBank: Mother's maiden name`nWork: Department + ID"}
    @{Type='txt'; Path="$BaseDir\Documents\Personal\bucket_list.txt"; Content="My Bucket List`n==============`n1. Visit Japan`n2. Learn piano`n3. Run a marathon`n4. Write a book`n5. Learn Spanish"}
    @{Type='txt'; Path="$BaseDir\Documents\Work\meeting_notes.txt"; Content="Meeting Notes - December 2024`n============================`nAttendees: John, Sarah, Mike`n`nAgenda:`n1. Q4 Review`n2. Budget`n3. Timeline`n`nAction Items:`n- Complete docs by Dec 15`n- Finalize tests"}
    @{Type='txt'; Path="$BaseDir\Documents\Work\employee_handbook.txt"; Content="Employee Handbook Summary`n========================`nWorking Hours: 9 AM - 5 PM`nVacation: 20 days/year`nRemote Work: 2 days/week`n`nContacts:`nHR: hr@company.com`nIT: support@company.com"}
    @{Type='txt'; Path="$BaseDir\Documents\Work\project_proposal.txt"; Content="Project Proposal: Digital Transformation`n========================================`nBudget: `$2.5 million`nTimeline: 18 months`nROI: 300% over 5 years`n`nPhases:`n1. Assessment`n2. Migration`n3. Automation"}
    @{Type='txt'; Path="$BaseDir\Documents\Finance\budget_2024.txt"; Content="Annual Budget 2024`n==================`nIncome: `$6,500/month`n`nExpenses:`n- Mortgage: `$1,800`n- Car: `$450`n- Utilities: `$350`n- Groceries: `$600`n`nSavings: `$1,300"}
    @{Type='txt'; Path="$BaseDir\Documents\Finance\tax_notes.txt"; Content="Tax Notes 2024`n==============`nDocuments needed:`n- W-2`n- 1099 forms`n- Mortgage interest`n- Donations receipts`n`nDeadline: April 15"}
    @{Type='txt'; Path="$BaseDir\Documents\Projects\ProjectAlpha\readme.txt"; Content="Project Alpha v2.1`n==================`nA data analytics platform.`n`nFeatures:`n- Real-time processing`n- Dashboards`n- API support`n`nRequirements: Node.js 18+, PostgreSQL 14+"}
    @{Type='txt'; Path="$BaseDir\Documents\Projects\ProjectAlpha\changelog.txt"; Content="Changelog`n=========`nv2.1.0 - Added notifications`nv2.0.0 - UI redesign`nv1.5.0 - Dark mode"}
    @{Type='txt'; Path="$BaseDir\Documents\Projects\ProjectBeta\specs.txt"; Content="Technical Specifications`n=======================`nCPU: 4 cores`nRAM: 16GB`nStorage: 100GB SSD`nOS: Ubuntu 22.04 or Windows Server 2022"}
    @{Type='txt'; Path="$BaseDir\Desktop\quick_notes.txt"; Content="Quick Notes`n===========`n- Call dentist`n- Pick up dry cleaning`n- Buy birthday gift`n- Car maintenance`n- Pay credit card"}
    @{Type='txt'; Path="$BaseDir\Desktop\todo_today.txt"; Content="Today's Tasks`n=============`n[ ] Standup 9 AM`n[ ] Review PRs`n[ ] Documentation`n[ ] Client call 3 PM`n[ ] Gym 6 PM"}
    @{Type='txt'; Path="$BaseDir\Desktop\contacts.txt"; Content="Important Contacts`n==================`nMom: 555-111-2222`nDad: 555-111-3333`nDoctor: 555-777-8888`nIT Support: 555-999-0000"}
    @{Type='txt'; Path="$BaseDir\Downloads\readme_software.txt"; Content="MyApp Pro - Installation Guide`n==============================`n1. Extract files`n2. Run setup.exe as admin`n3. Follow wizard`n4. Restart PC`n`nSupport: support@myapp.com"}
    @{Type='txt'; Path="$BaseDir\Downloads\LICENSE.txt"; Content="SOFTWARE LICENSE`n================`nCopyright (c) 2024 MyApp Inc.`n`nPermission granted for personal use.`nTHE SOFTWARE IS PROVIDED AS IS."}
    @{Type='txt'; Path="$BaseDir\Backup\OldFiles\resume_2022.txt"; Content="JOHN DOE - Resume 2022`n=====================`nSoftware Developer`njohndoe@email.com`n`nExperience:`n- Tech Corp (2020-2022)`n- StartUp Inc (2018-2020)"}
    @{Type='txt'; Path="$BaseDir\Backup\OldFiles\old_notes.txt"; Content="Archive Notes 2022`n==================`nJan - Q1 goals`nFeb - Budget review`nMar - Product launch`nApr - Team building"}
    @{Type='txt'; Path="$BaseDir\Videos\video_notes.txt"; Content="Video Collection`n================`nvacation_clip.avi - Beach 2024`nbirthday.avi - Party`nmovie.mkv - Downloaded"}
    @{Type='txt'; Path="$BaseDir\Music\Playlists\workout.txt"; Content="Workout Playlist`n================`n1. Eye of the Tiger`n2. Lose Yourself`n3. Stronger`n4. Thunder`n5. Believer"}

    # ===== CSV FILES =====
    @{Type='csv'; Path="$BaseDir\Documents\Work\employees.csv"; Content="Name,Email,Phone,Department,Salary`nJohn Smith,jsmith@co.com,555-0101,Engineering,85000`nSarah Johnson,sjohnson@co.com,555-0102,Marketing,72000`nMike Williams,mwilliams@co.com,555-0103,Sales,68000`nLisa Brown,lbrown@co.com,555-0104,HR,65000"}
    @{Type='csv'; Path="$BaseDir\Documents\Finance\expenses.csv"; Content="Date,Description,Category,Amount`n2024-12-01,Grocery,Food,-125.50`n2024-12-02,Gas,Transport,-45.00`n2024-12-03,Electric,Utilities,-150.00`n2024-12-04,Restaurant,Dining,-65.75`n2024-12-05,Amazon,Shopping,-89.99"}
    @{Type='csv'; Path="$BaseDir\Documents\Work\inventory.csv"; Content="Product,Category,Price,Stock,SKU`nLaptop Pro,Electronics,1299.99,45,SKU-001`nWireless Mouse,Accessories,29.99,150,SKU-002`nUSB Hub,Accessories,49.99,80,SKU-003`nMonitor 27in,Electronics,399.99,30,SKU-004"}
    @{Type='csv'; Path="$BaseDir\Downloads\sample_data.csv"; Content="ID,Name,Email,Status`n1,Alice,alice@ex.com,Active`n2,Bob,bob@ex.com,Pending`n3,Carol,carol@ex.com,Active`n4,David,david@ex.com,Inactive"}

    # ===== JSON FILES =====
    @{Type='json'; Path="$BaseDir\Config\settings.json"; Content='{"application":{"name":"MyApp","version":"3.2.1"},"database":{"host":"localhost","port":5432},"features":{"darkMode":true,"notifications":true}}'}
    @{Type='json'; Path="$BaseDir\Config\user_preferences.json"; Content='{"user":{"theme":"dark","language":"en-US","timezone":"America/New_York"},"notifications":{"email":true,"push":true,"sms":false}}'}

    # ===== XML FILES =====
    @{Type='xml'; Path="$BaseDir\Config\config.xml"; Content='<?xml version="1.0"?><configuration><appSettings><add key="AppName" value="DocManager"/><add key="Version" value="2.0"/></appSettings></configuration>'}

    # ===== INI FILES =====
    @{Type='ini'; Path="$BaseDir\Config\application.ini"; Content="[General]`nAppName=MyApplication`nVersion=1.5.2`n`n[Display]`nWidth=1920`nHeight=1080`nFullscreen=false`n`n[Audio]`nVolume=80"}

    # ===== LOG FILES =====
    @{Type='txt'; Path="$BaseDir\Documents\Work\application.log"; Content="[2024-12-14 08:00:15] [INFO] Application started`n[2024-12-14 08:00:16] [INFO] Config loaded`n[2024-12-14 08:00:17] [INFO] Database connected`n[2024-12-14 08:15:30] [WARN] High memory: 85%`n[2024-12-14 09:05:33] [ERROR] Record 5823 invalid"}
    @{Type='txt'; Path="$BaseDir\Downloads\download_history.log"; Content="[INFO] Downloaded: report_q4.pdf`n[INFO] Downloaded: presentation.pptx`n[INFO] Downloaded: installer.exe`n[INFO] Downloaded: photos.zip"}

    # ===== HTML FILES =====
    @{Type='html'; Path="$BaseDir\Documents\Personal\bookmarks.html"; Content='<!DOCTYPE html><html><head><title>Bookmarks</title></head><body><h1>Favorites</h1><ul><li><a href="https://github.com">GitHub</a></li><li><a href="https://stackoverflow.com">Stack Overflow</a></li></ul></body></html>'}

    # ===== M3U PLAYLISTS =====
    @{Type='txt'; Path="$BaseDir\Music\Playlists\favorites.m3u"; Content="#EXTM3U`n#EXTINF:240,Artist1 - Song One`nC:\Music\song1.mp3`n#EXTINF:195,Artist2 - Song Two`nC:\Music\song2.mp3"}
    @{Type='txt'; Path="$BaseDir\Videos\my_videos.m3u"; Content="#EXTM3U`n#EXTINF:120,Vacation Clip`nvacation_clip.avi`n#EXTINF:180,Birthday`nbirthday.avi"}

    # ===== SRT SUBTITLES =====
    @{Type='txt'; Path="$BaseDir\Videos\vacation_clip.srt"; Content="1`n00:00:00,000 --> 00:00:05,000`nWelcome to our vacation!`n`n2`n00:00:05,001 --> 00:00:10,000`nBeautiful beach sunset."}
)

# Binary files with headers
$BinaryFiles = @(
    # BMP files (10x10 pixel, simple)
    @{Path="$BaseDir\Pictures\Vacation2024\beach_sunset.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=2}
    @{Path="$BaseDir\Pictures\Vacation2024\mountain_view.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=2}
    @{Path="$BaseDir\Pictures\Vacation2024\city_lights.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=3}
    @{Path="$BaseDir\Pictures\Vacation2024\panorama.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=5}
    @{Path="$BaseDir\Pictures\Family\portrait.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=2}
    @{Path="$BaseDir\Pictures\Family\birthday.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=3}
    @{Path="$BaseDir\Pictures\Screenshots\desktop.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=2}
    @{Path="$BaseDir\Pictures\Screenshots\error.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=1}
    @{Path="$BaseDir\Desktop\icon.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=1}
    @{Path="$BaseDir\Downloads\wallpaper.bmp"; Header=[byte[]]@(0x42,0x4D,0x46,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x36,0x00,0x00,0x00,0x28,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x01,0x00,0x18,0x00); SizeKB=4}

    # JPG files
    @{Path="$BaseDir\Pictures\Vacation2024\beach_photo_001.jpg"; Header=[byte[]]@(0xFF,0xD8,0xFF,0xE0,0x00,0x10,0x4A,0x46,0x49,0x46,0x00,0x01,0x01,0x00,0x00,0x01,0x00,0x01,0x00,0x00); SizeKB=2048}
    @{Path="$BaseDir\Pictures\Vacation2024\beach_photo_002.jpg"; Header=[byte[]]@(0xFF,0xD8,0xFF,0xE0,0x00,0x10,0x4A,0x46,0x49,0x46,0x00,0x01,0x01,0x00,0x00,0x01,0x00,0x01,0x00,0x00); SizeKB=3072}
    @{Path="$BaseDir\Pictures\Vacation2024\sunset_panorama.jpg"; Header=[byte[]]@(0xFF,0xD8,0xFF,0xE0,0x00,0x10,0x4A,0x46,0x49,0x46,0x00,0x01,0x01,0x00,0x00,0x01,0x00,0x01,0x00,0x00); SizeKB=8192}

    # PNG files
    @{Path="$BaseDir\Pictures\Screenshots\app_screenshot.png"; Header=[byte[]]@(0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52); SizeKB=1024}
    @{Path="$BaseDir\Pictures\Screenshots\error_dialog.png"; Header=[byte[]]@(0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52); SizeKB=512}

    # GIF file
    @{Path="$BaseDir\Pictures\Family\animation.gif"; Header=[byte[]]@(0x47,0x49,0x46,0x38,0x39,0x61,0x10,0x00,0x10,0x00,0x80,0x00,0x00); SizeKB=2048}

    # PSD file
    @{Path="$BaseDir\Pictures\Family\photo_edit.psd"; Header=[byte[]]@(0x38,0x42,0x50,0x53,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03); SizeKB=20480}

    # MP3 files
    @{Path="$BaseDir\Music\favorite_song.mp3"; Header=[byte[]]@(0x49,0x44,0x33,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFB,0x90,0x00); SizeKB=4096}
    @{Path="$BaseDir\Music\podcast_episode.mp3"; Header=[byte[]]@(0x49,0x44,0x33,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFB,0x90,0x00); SizeKB=20480}
    @{Path="$BaseDir\Music\audiobook_ch1.mp3"; Header=[byte[]]@(0x49,0x44,0x33,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0xFB,0x90,0x00); SizeKB=51200}

    # WAV file
    @{Path="$BaseDir\Music\recording.wav"; Header=[byte[]]@(0x52,0x49,0x46,0x46,0x00,0x00,0x00,0x00,0x57,0x41,0x56,0x45,0x66,0x6D,0x74,0x20); SizeKB=10240}

    # FLAC file
    @{Path="$BaseDir\Music\hifi_track.flac"; Header=[byte[]]@(0x66,0x4C,0x61,0x43,0x00,0x00,0x00,0x22); SizeKB=30720}

    # AVI files
    @{Path="$BaseDir\Videos\vacation_clip.avi"; Header=[byte[]]@(0x52,0x49,0x46,0x46,0x00,0x00,0x00,0x00,0x41,0x56,0x49,0x20,0x4C,0x49,0x53,0x54); SizeKB=5120}
    @{Path="$BaseDir\Videos\birthday_2024.avi"; Header=[byte[]]@(0x52,0x49,0x46,0x46,0x00,0x00,0x00,0x00,0x41,0x56,0x49,0x20,0x4C,0x49,0x53,0x54); SizeKB=8192}

    # MP4 files
    @{Path="$BaseDir\Videos\tutorial_video.mp4"; Header=[byte[]]@(0x00,0x00,0x00,0x20,0x66,0x74,0x79,0x70,0x69,0x73,0x6F,0x6D,0x00,0x00,0x02,0x00); SizeKB=10240}
    @{Path="$BaseDir\Videos\screen_recording.mp4"; Header=[byte[]]@(0x00,0x00,0x00,0x20,0x66,0x74,0x79,0x70,0x69,0x73,0x6F,0x6D,0x00,0x00,0x02,0x00); SizeKB=8192}
    @{Path="$BaseDir\Videos\presentation.mp4"; Header=[byte[]]@(0x00,0x00,0x00,0x20,0x66,0x74,0x79,0x70,0x69,0x73,0x6F,0x6D,0x00,0x00,0x02,0x00); SizeKB=51200}

    # MKV file
    @{Path="$BaseDir\Videos\movie_backup.mkv"; Header=[byte[]]@(0x1A,0x45,0xDF,0xA3,0x93,0x42,0x82,0x88,0x6D,0x61,0x74,0x72,0x6F,0x73,0x6B,0x61); SizeKB=102400}

    # DOCX files (ZIP-based)
    @{Path="$BaseDir\Documents\Work\annual_report.docx"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x06,0x00,0x08,0x00,0x00,0x00,0x21,0x00); SizeKB=2048}
    @{Path="$BaseDir\Documents\Work\contract.docx"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x06,0x00,0x08,0x00,0x00,0x00,0x21,0x00); SizeKB=1024}
    @{Path="$BaseDir\Documents\Personal\novel_draft.docx"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x06,0x00,0x08,0x00,0x00,0x00,0x21,0x00); SizeKB=5120}

    # XLSX files
    @{Path="$BaseDir\Documents\Finance\financial_model.xlsx"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x06,0x00,0x08,0x00,0x00,0x00,0x21,0x00); SizeKB=3072}
    @{Path="$BaseDir\Documents\Work\sales_data.xlsx"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x06,0x00,0x08,0x00,0x00,0x00,0x21,0x00); SizeKB=8192}

    # PPTX files
    @{Path="$BaseDir\Documents\Work\quarterly_pres.pptx"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x06,0x00,0x08,0x00,0x00,0x00,0x21,0x00); SizeKB=10240}
    @{Path="$BaseDir\Documents\Projects\ProjectAlpha\kickoff.pptx"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x06,0x00,0x08,0x00,0x00,0x00,0x21,0x00); SizeKB=5120}

    # PDF files
    @{Path="$BaseDir\Documents\Work\user_manual.pdf"; Header=[byte[]]@(0x25,0x50,0x44,0x46,0x2D,0x31,0x2E,0x37,0x0A,0x25,0xE2,0xE3,0xCF,0xD3); SizeKB=4096}
    @{Path="$BaseDir\Documents\Finance\tax_return.pdf"; Header=[byte[]]@(0x25,0x50,0x44,0x46,0x2D,0x31,0x2E,0x37,0x0A,0x25,0xE2,0xE3,0xCF,0xD3); SizeKB=2048}
    @{Path="$BaseDir\Documents\Personal\ebook.pdf"; Header=[byte[]]@(0x25,0x50,0x44,0x46,0x2D,0x31,0x2E,0x37,0x0A,0x25,0xE2,0xE3,0xCF,0xD3); SizeKB=20480}
    @{Path="$BaseDir\Downloads\invoice.pdf"; Header=[byte[]]@(0x25,0x50,0x44,0x46,0x2D,0x31,0x2E,0x37,0x0A,0x25,0xE2,0xE3,0xCF,0xD3); SizeKB=512}

    # EXE files
    @{Path="$BaseDir\Downloads\setup_myapp.exe"; Header=[byte[]]@(0x4D,0x5A,0x90,0x00,0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xFF,0xFF,0x00,0x00,0x50,0x45,0x00,0x00); SizeKB=51200}
    @{Path="$BaseDir\Downloads\portable_tool.exe"; Header=[byte[]]@(0x4D,0x5A,0x90,0x00,0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xFF,0xFF,0x00,0x00,0x50,0x45,0x00,0x00); SizeKB=10240}

    # DLL file
    @{Path="$BaseDir\Downloads\runtime.dll"; Header=[byte[]]@(0x4D,0x5A,0x90,0x00,0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xFF,0xFF,0x00,0x00,0x50,0x45,0x00,0x00); SizeKB=2048}

    # MSI file
    @{Path="$BaseDir\Downloads\software_installer.msi"; Header=[byte[]]@(0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00); SizeKB=102400}

    # ZIP files
    @{Path="$BaseDir\Downloads\project_backup.zip"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x00,0x00,0x08,0x00); SizeKB=20480}
    @{Path="$BaseDir\Backup\documents_backup.zip"; Header=[byte[]]@(0x50,0x4B,0x03,0x04,0x14,0x00,0x00,0x00,0x08,0x00); SizeKB=51200}

    # RAR file
    @{Path="$BaseDir\Downloads\photos_archive.rar"; Header=[byte[]]@(0x52,0x61,0x72,0x21,0x1A,0x07,0x01,0x00); SizeKB=30720}

    # 7Z file
    @{Path="$BaseDir\Backup\full_backup.7z"; Header=[byte[]]@(0x37,0x7A,0xBC,0xAF,0x27,0x1C,0x00,0x04); SizeKB=102400}

    # SQLite DB files
    @{Path="$BaseDir\Config\app_database.db"; Header=[byte[]]@(0x53,0x51,0x4C,0x69,0x74,0x65,0x20,0x66,0x6F,0x72,0x6D,0x61,0x74,0x20,0x33,0x00); SizeKB=4096}
    @{Path="$BaseDir\Documents\Work\contacts.db"; Header=[byte[]]@(0x53,0x51,0x4C,0x69,0x74,0x65,0x20,0x66,0x6F,0x72,0x6D,0x61,0x74,0x20,0x33,0x00); SizeKB=2048}
)

# Large files (created with streaming)
$LargeFiles = @(
    @{Path="$BaseDir\Videos\full_movie_hd.mp4"; Header=[byte[]]@(0x00,0x00,0x00,0x20,0x66,0x74,0x79,0x70,0x69,0x73,0x6F,0x6D); SizeBytes=209715200}  # 200 MB
    @{Path="$BaseDir\Backup\system_image.iso"; Header=[byte[]]@(0x43,0x44,0x30,0x30,0x31,0x01,0x00); SizeBytes=157286400}  # 150 MB
    @{Path="$BaseDir\Downloads\game_installer.exe"; Header=[byte[]]@(0x4D,0x5A,0x90,0x00,0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xFF,0xFF); SizeBytes=104857600}  # 100 MB
)

# Create runspace pool
$MaxThreads = [Environment]::ProcessorCount * 2
$RunspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads)
$RunspacePool.Open()

$Jobs = @()
$Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

# Create text files in parallel
Write-Host "[*] Creating text/config files..." -ForegroundColor Cyan
foreach ($file in $FilesToCreate) {
    $PowerShell = [powershell]::Create()
    $PowerShell.RunspacePool = $RunspacePool

    [void]$PowerShell.AddScript({
        param($path, $content)
        $dir = [IO.Path]::GetDirectoryName($path)
        if (!(Test-Path $dir)) { [IO.Directory]::CreateDirectory($dir) | Out-Null }
        [IO.File]::WriteAllText($path, $content)
    }).AddArgument($file.Path).AddArgument($file.Content)

    $Jobs += @{
        PowerShell = $PowerShell
        Handle = $PowerShell.BeginInvoke()
        Path = $file.Path
    }
}

# Create binary files in parallel
Write-Host "[*] Creating binary files (images, audio, video, archives)..." -ForegroundColor Cyan
foreach ($file in $BinaryFiles) {
    $PowerShell = [powershell]::Create()
    $PowerShell.RunspacePool = $RunspacePool

    [void]$PowerShell.AddScript({
        param($path, $header, $sizeKB)
        $dir = [IO.Path]::GetDirectoryName($path)
        if (!(Test-Path $dir)) { [IO.Directory]::CreateDirectory($dir) | Out-Null }
        $size = $sizeKB * 1024
        $paddingSize = [Math]::Max(0, $size - $header.Length)
        $padding = New-Object byte[] $paddingSize
        (New-Object Random).NextBytes($padding)
        $all = $header + $padding
        [IO.File]::WriteAllBytes($path, $all)
    }).AddArgument($file.Path).AddArgument($file.Header).AddArgument($file.SizeKB)

    $Jobs += @{
        PowerShell = $PowerShell
        Handle = $PowerShell.BeginInvoke()
        Path = $file.Path
    }
}

# Wait for small/medium files to complete
Write-Host "[*] Waiting for files to complete..." -ForegroundColor Cyan
$completed = 0
foreach ($job in $Jobs) {
    $job.PowerShell.EndInvoke($job.Handle)
    $job.PowerShell.Dispose()
    $completed++
    if ($completed % 20 -eq 0) {
        Write-Host "    Completed: $completed / $($Jobs.Count) files"
    }
}
Write-Host "    Completed: $($Jobs.Count) / $($Jobs.Count) files" -ForegroundColor Green

# Create large files (sequential but with progress)
Write-Host "[*] Creating large files (this may take a moment)..." -ForegroundColor Yellow
foreach ($file in $LargeFiles) {
    $sizeMB = [Math]::Round($file.SizeBytes / 1MB, 0)
    Write-Host "    Creating: $([IO.Path]::GetFileName($file.Path)) ($sizeMB MB)..." -NoNewline

    $fs = [IO.File]::Create($file.Path)
    $fs.Write($file.Header, 0, $file.Header.Length)
    $buffer = New-Object byte[] 4194304  # 4 MB buffer
    $rand = New-Object Random
    $written = $file.Header.Length

    while ($written -lt $file.SizeBytes) {
        $toWrite = [Math]::Min(4194304, $file.SizeBytes - $written)
        if ($toWrite -lt 4194304) { $buffer = New-Object byte[] $toWrite }
        $rand.NextBytes($buffer)
        $fs.Write($buffer, 0, $toWrite)
        $written += $toWrite
    }
    $fs.Close()
    Write-Host " Done" -ForegroundColor Green
}

# Cleanup
$RunspacePool.Close()
$RunspacePool.Dispose()

$Stopwatch.Stop()
$TotalFiles = $FilesToCreate.Count + $BinaryFiles.Count + $LargeFiles.Count
$ElapsedSeconds = [Math]::Round($Stopwatch.Elapsed.TotalSeconds, 2)

Write-Host ""
Write-Host "[+] Created $TotalFiles files in $ElapsedSeconds seconds" -ForegroundColor Green

# Calculate total size
$totalSize = (Get-ChildItem -Recurse $BaseDir -File | Measure-Object -Property Length -Sum).Sum
$totalSizeMB = [Math]::Round($totalSize / 1MB, 2)
Write-Host "[+] Total size: $totalSizeMB MB" -ForegroundColor Green

