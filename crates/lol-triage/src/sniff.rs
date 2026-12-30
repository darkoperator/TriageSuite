#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    AmcacheFileEntries,
    AmcacheDriverBinaries,
    AppCompatCache,
    Mft,
    Prefetch,
    RecycleBin,
}

pub fn sniff(header_line: &str) -> Option<SourceKind> {
    match header_line {
        // AmcacheParser before 2026.10, and 2026.10 / AmcacheTriage with six
        // columns appended.
        "ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,FileExtension,LinkDate,ProductName,Size,Version,ProductVersion,LongPathHash,BinaryType,IsPeFile,BinFileVersion,BinProductVersion,Usn,Language,Description"
        | "ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,FileExtension,LinkDate,ProductName,Size,Version,ProductVersion,LongPathHash,BinaryType,IsPeFile,BinFileVersion,BinProductVersion,Usn,Language,Description,OriginalFileName,Publisher,Sha256,KeyName,AppxPackageFullName,AppxPackageRelativeId" => {
            Some(SourceKind::AmcacheFileEntries)
        }
        "KeyName,KeyLastWriteTimestamp,DriverTimeStamp,DriverLastWriteTime,DriverName,DriverInBox,DriverIsKernelMode,DriverSigned,DriverCheckSum,DriverCompany,DriverId,DriverPackageStrongName,DriverType,DriverVersion,ImageSize,Inf,Product,ProductVersion,Service,WdfVersion" => {
            Some(SourceKind::AmcacheDriverBinaries)
        }
        // AppCompatCacheParser before 2026.10, and 2026.10 / AppCompatTriage
        // with FromSlack appended.
        "ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile"
        | "ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile,FromSlack" => {
            Some(SourceKind::AppCompatCache)
        }
        // MFTriage before 2026.10 (34 columns), and MFTriage 2026.10 /
        // MFTECmd 2026.10.3+ default output with ParseErrors appended (35).
        // MFTECmd 2026.5 to 2026.10.2 also wrote ResidentDataBase64,
        // ResidentDataHex and ResidentDataASCII after SourceFile (37 columns
        // in 2026.5); those headers are not accepted, as LolTriage reads the
        // suite's output.
        "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents,SourceFile"
        | "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents,SourceFile,ParseErrors" => {
            Some(SourceKind::Mft)
        }
        // PECmd before 2026.10, and 2026.10 / PETriage with FullPath and
        // PathValidated inserted after ExecutableName.
        "Note,SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,Hash,Size,Version,RunCount,LastRun,PreviousRun0,PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,PreviousRun5,PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,Volume1Serial,Volume1Created,Directories,FilesLoaded,ParsingError"
        | "Note,SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,FullPath,PathValidated,Hash,Size,Version,RunCount,LastRun,PreviousRun0,PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,PreviousRun5,PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,Volume1Serial,Volume1Created,Directories,FilesLoaded,ParsingError" => {
            Some(SourceKind::Prefetch)
        }
        // RBCmd before 2026.10, and 2026.10 / RBTriage with Removed appended.
        "SourceName,FileType,FileName,FileSize,DeletedOn"
        | "SourceName,FileType,FileName,FileSize,DeletedOn,Removed" => {
            Some(SourceKind::RecycleBin)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_all_six_known_headers() {
        assert_eq!(
            sniff("ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,FileExtension,LinkDate,ProductName,Size,Version,ProductVersion,LongPathHash,BinaryType,IsPeFile,BinFileVersion,BinProductVersion,Usn,Language,Description"),
            Some(SourceKind::AmcacheFileEntries)
        );
        assert_eq!(
            sniff("KeyName,KeyLastWriteTimestamp,DriverTimeStamp,DriverLastWriteTime,DriverName,DriverInBox,DriverIsKernelMode,DriverSigned,DriverCheckSum,DriverCompany,DriverId,DriverPackageStrongName,DriverType,DriverVersion,ImageSize,Inf,Product,ProductVersion,Service,WdfVersion"),
            Some(SourceKind::AmcacheDriverBinaries)
        );
        assert_eq!(
            sniff("ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile"),
            Some(SourceKind::AppCompatCache)
        );
        // AppCompatCacheParser 2026.10 (and AppCompatTriage) append FromSlack.
        assert_eq!(
            sniff("ControlSet,CacheEntryPosition,Path,LastModifiedTimeUTC,Executed,Duplicate,SourceFile,FromSlack"),
            Some(SourceKind::AppCompatCache)
        );
        assert_eq!(
            sniff("EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents,SourceFile"),
            Some(SourceKind::Mft)
        );
        assert_eq!(
            sniff("Note,SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,Hash,Size,Version,RunCount,LastRun,PreviousRun0,PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,PreviousRun5,PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,Volume1Serial,Volume1Created,Directories,FilesLoaded,ParsingError"),
            Some(SourceKind::Prefetch)
        );
        // PECmd 2026.10 (and PETriage) insert FullPath, PathValidated.
        assert_eq!(
            sniff("Note,SourceFilename,SourceCreated,SourceModified,SourceAccessed,ExecutableName,FullPath,PathValidated,Hash,Size,Version,RunCount,LastRun,PreviousRun0,PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,PreviousRun5,PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,Volume1Serial,Volume1Created,Directories,FilesLoaded,ParsingError"),
            Some(SourceKind::Prefetch)
        );
        assert_eq!(
            sniff("SourceName,FileType,FileName,FileSize,DeletedOn"),
            Some(SourceKind::RecycleBin)
        );
        // RBCmd 2026.10 (and RBTriage) append Removed.
        assert_eq!(
            sniff("SourceName,FileType,FileName,FileSize,DeletedOn,Removed"),
            Some(SourceKind::RecycleBin)
        );
    }

    #[test]
    fn mft_2026_10_header_is_recognized() {
        assert_eq!(
            sniff("EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents,SourceFile,ParseErrors"),
            Some(SourceKind::Mft)
        );
    }

    #[test]
    fn amcache_file_entries_2026_10_header_is_recognized() {
        assert_eq!(
            sniff("ApplicationName,ProgramId,FileKeyLastWriteTimestamp,SHA1,IsOsComponent,FullPath,Name,FileExtension,LinkDate,ProductName,Size,Version,ProductVersion,LongPathHash,BinaryType,IsPeFile,BinFileVersion,BinProductVersion,Usn,Language,Description,OriginalFileName,Publisher,Sha256,KeyName,AppxPackageFullName,AppxPackageRelativeId"),
            Some(SourceKind::AmcacheFileEntries)
        );
    }

    /// MFTECmd 2026.5.0's header, as it wrote it over the DESKTOP capture
    /// (37 columns: the three ResidentData columns after SourceFile). Not a
    /// suite schema, so not accepted.
    #[test]
    fn mftecmd_2026_5_resident_data_header_is_not_accepted() {
        assert_eq!(
            sniff("EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,SI<FN,uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents,SourceFile,ResidentDataBase64,ResidentDataHex,ResidentDataASCII"),
            None
        );
    }

    #[test]
    fn unknown_header_returns_none() {
        assert_eq!(sniff("Foo,Bar,Baz"), None);
        assert_eq!(sniff(""), None);
    }
}
