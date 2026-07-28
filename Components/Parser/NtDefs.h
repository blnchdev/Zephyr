#pragma once
#include <Windows.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

typedef enum _PROCESSINFOCLASS
{
	ProcessBasicInformation,                // q: PROCESS_BASIC_INFORMATION, PROCESS_EXTENDED_BASIC_INFORMATION
	ProcessQuotaLimits,                     // qs: QUOTA_LIMITS, QUOTA_LIMITS_EX
	ProcessIoCounters,                      // q: IO_COUNTERS
	ProcessVmCounters,                      // q: VM_COUNTERS, VM_COUNTERS_EX, VM_COUNTERS_EX2
	ProcessTimes,                           // q: KERNEL_USER_TIMES
	ProcessBasePriority,                    // s: KPRIORITY
	ProcessRaisePriority,                   // s: ULONG
	ProcessDebugPort,                       // q: HANDLE
	ProcessExceptionPort,                   // s: PROCESS_EXCEPTION_PORT (requires SeTcbPrivilege)
	ProcessAccessToken,                     // s: PROCESS_ACCESS_TOKEN
	ProcessLdtInformation,                  // qs: PROCESS_LDT_INFORMATION // 10
	ProcessLdtSize,                         // s: PROCESS_LDT_SIZE
	ProcessDefaultHardErrorMode,            // qs: ULONG
	ProcessIoPortHandlers,                  // (kernel-mode only) // s: PROCESS_IO_PORT_HANDLER_INFORMATION
	ProcessPooledUsageAndLimits,            // q: POOLED_USAGE_AND_LIMITS
	ProcessWorkingSetWatch,                 // q: PROCESS_WS_WATCH_INFORMATION[]; s: void
	ProcessUserModeIOPL,                    // qs: ULONG (requires SeTcbPrivilege)
	ProcessEnableAlignmentFaultFixup,       // s: BOOLEAN
	ProcessPriorityClass,                   // qs: PROCESS_PRIORITY_CLASS
	ProcessWx86Information,                 // qs: ULONG (requires SeTcbPrivilege) (VdmAllowed)
	ProcessHandleCount,                     // q: ULONG, PROCESS_HANDLE_INFORMATION // 20
	ProcessAffinityMask,                    // (q >WIN7)s: KAFFINITY, qs: GROUP_AFFINITY
	ProcessPriorityBoost,                   // qs: ULONG
	ProcessDeviceMap,                       // qs: PROCESS_DEVICEMAP_INFORMATION, PROCESS_DEVICEMAP_INFORMATION_EX
	ProcessSessionInformation,              // q: PROCESS_SESSION_INFORMATION
	ProcessForegroundInformation,           // s: PROCESS_FOREGROUND_BACKGROUND
	ProcessWow64Information,                // q: ULONG_PTR
	ProcessImageFileName,                   // q: UNICODE_STRING
	ProcessLUIDDeviceMapsEnabled,           // q: ULONG
	ProcessBreakOnTermination,              // qs: ULONG
	ProcessDebugObjectHandle,               // q: HANDLE // 30
	ProcessDebugFlags,                      // qs: ULONG
	ProcessHandleTracing,                   // q: PROCESS_HANDLE_TRACING_QUERY; s: PROCESS_HANDLE_TRACING_ENABLE[_EX] or void to disable
	ProcessIoPriority,                      // qs: IO_PRIORITY_HINT
	ProcessExecuteFlags,                    // qs: ULONG (MEM_EXECUTE_OPTION_*)
	ProcessTlsInformation,                  // PROCESS_TLS_INFORMATION // ProcessResourceManagement
	ProcessCookie,                          // q: ULONG
	ProcessImageInformation,                // q: SECTION_IMAGE_INFORMATION
	ProcessCycleTime,                       // q: PROCESS_CYCLE_TIME_INFORMATION // since VISTA
	ProcessPagePriority,                    // qs: PAGE_PRIORITY_INFORMATION
	ProcessInstrumentationCallback,         // s: PVOID or PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION // 40
	ProcessThreadStackAllocation,           // s: PROCESS_STACK_ALLOCATION_INFORMATION, PROCESS_STACK_ALLOCATION_INFORMATION_EX
	ProcessWorkingSetWatchEx,               // q: PROCESS_WS_WATCH_INFORMATION_EX[]; s: void
	ProcessImageFileNameWin32,              // q: UNICODE_STRING
	ProcessImageFileMapping,                // q: HANDLE (input)
	ProcessAffinityUpdateMode,              // qs: PROCESS_AFFINITY_UPDATE_MODE
	ProcessMemoryAllocationMode,            // qs: PROCESS_MEMORY_ALLOCATION_MODE
	ProcessGroupInformation,                // q: USHORT[]
	ProcessTokenVirtualizationEnabled,      // s: ULONG
	ProcessConsoleHostProcess,              // qs: ULONG_PTR // ProcessOwnerInformation
	ProcessWindowInformation,               // q: PROCESS_WINDOW_INFORMATION // 50
	ProcessHandleInformation,               // q: PROCESS_HANDLE_SNAPSHOT_INFORMATION // since WIN8
	ProcessMitigationPolicy,                // s: PROCESS_MITIGATION_POLICY_INFORMATION
	ProcessDynamicFunctionTableInformation, // s: PROCESS_DYNAMIC_FUNCTION_TABLE_INFORMATION
	ProcessHandleCheckingMode,              // qs: ULONG; s: 0 disables, otherwise enables
	ProcessKeepAliveCount,                  // q: PROCESS_KEEPALIVE_COUNT_INFORMATION
	ProcessRevokeFileHandles,               // s: PROCESS_REVOKE_FILE_HANDLES_INFORMATION
	ProcessWorkingSetControl,               // s: PROCESS_WORKING_SET_CONTROL
	ProcessHandleTable,                     // q: ULONG[] // since WINBLUE
	ProcessCheckStackExtentsMode,           // qs: ULONG // KPROCESS->CheckStackExtents (CFG)
	ProcessCommandLineInformation,          // q: UNICODE_STRING // 60
	ProcessProtectionInformation,           // q: PS_PROTECTION
	ProcessMemoryExhaustion,                // s: PROCESS_MEMORY_EXHAUSTION_INFO // since THRESHOLD
	ProcessFaultInformation,                // s: PROCESS_FAULT_INFORMATION
	ProcessTelemetryIdInformation,          // q: PROCESS_TELEMETRY_ID_INFORMATION
	ProcessCommitReleaseInformation,        // qs: PROCESS_COMMIT_RELEASE_INFORMATION
	ProcessDefaultCpuSetsInformation,       // qs: SYSTEM_CPU_SET_INFORMATION[5]
	ProcessAllowedCpuSetsInformation,       // qs: SYSTEM_CPU_SET_INFORMATION[5]
	ProcessSubsystemProcess,
	ProcessJobMemoryInformation,                 // q: PROCESS_JOB_MEMORY_INFO
	ProcessInPrivate,                            // q: BOOLEAN; s: void // ETW // since THRESHOLD2 // 70
	ProcessRaiseUMExceptionOnInvalidHandleClose, // qs: ULONG; s: 0 disables, otherwise enables
	ProcessIumChallengeResponse,
	ProcessChildProcessInformation,         // q: PROCESS_CHILD_PROCESS_INFORMATION
	ProcessHighGraphicsPriorityInformation, // qs: BOOLEAN (requires SeTcbPrivilege)
	ProcessSubsystemInformation,            // q: SUBSYSTEM_INFORMATION_TYPE // since REDSTONE2
	ProcessEnergyValues,                    // q: PROCESS_ENERGY_VALUES, PROCESS_EXTENDED_ENERGY_VALUES
	ProcessPowerThrottlingState,            // qs: POWER_THROTTLING_PROCESS_STATE
	ProcessReserved3Information,            // ProcessActivityThrottlePolicy // PROCESS_ACTIVITY_THROTTLE_POLICY
	ProcessWin32kSyscallFilterInformation,  // q: WIN32K_SYSCALL_FILTER
	ProcessDisableSystemAllowedCpuSets,     // s: BOOLEAN // 80
	ProcessWakeInformation,                 // q: PROCESS_WAKE_INFORMATION
	ProcessEnergyTrackingState,             // qs: PROCESS_ENERGY_TRACKING_STATE
	ProcessManageWritesToExecutableMemory,  // MANAGE_WRITES_TO_EXECUTABLE_MEMORY // since REDSTONE3
	ProcessCaptureTrustletLiveDump,
	ProcessTelemetryCoverage, // q: TELEMETRY_COVERAGE_HEADER; s: TELEMETRY_COVERAGE_POINT
	ProcessEnclaveInformation,
	ProcessEnableReadWriteVmLogging,           // qs: PROCESS_READWRITEVM_LOGGING_INFORMATION
	ProcessUptimeInformation,                  // q: PROCESS_UPTIME_INFORMATION
	ProcessImageSection,                       // q: HANDLE
	ProcessDebugAuthInformation,               // since REDSTONE4 // 90
	ProcessSystemResourceManagement,           // s: PROCESS_SYSTEM_RESOURCE_MANAGEMENT
	ProcessSequenceNumber,                     // q: ULONGLONG
	ProcessLoaderDetour,                       // since REDSTONE5
	ProcessSecurityDomainInformation,          // q: PROCESS_SECURITY_DOMAIN_INFORMATION
	ProcessCombineSecurityDomainsInformation,  // s: PROCESS_COMBINE_SECURITY_DOMAINS_INFORMATION
	ProcessEnableLogging,                      // qs: PROCESS_LOGGING_INFORMATION
	ProcessLeapSecondInformation,              // qs: PROCESS_LEAP_SECOND_INFORMATION
	ProcessFiberShadowStackAllocation,         // s: PROCESS_FIBER_SHADOW_STACK_ALLOCATION_INFORMATION // since 19H1
	ProcessFreeFiberShadowStackAllocation,     // s: PROCESS_FREE_FIBER_SHADOW_STACK_ALLOCATION_INFORMATION
	ProcessAltSystemCallInformation,           // s: PROCESS_SYSCALL_PROVIDER_INFORMATION // since 20H1 // 100
	ProcessDynamicEHContinuationTargets,       // s: PROCESS_DYNAMIC_EH_CONTINUATION_TARGETS_INFORMATION
	ProcessDynamicEnforcedCetCompatibleRanges, // s: PROCESS_DYNAMIC_ENFORCED_ADDRESS_RANGE_INFORMATION // since 20H2
	ProcessCreateStateChange,                  // since WIN11
	ProcessApplyStateChange,
	ProcessEnableOptionalXStateFeatures, // s: ULONG64 // optional XState feature bitmask
	ProcessAltPrefetchParam,             // qs: OVERRIDE_PREFETCH_PARAMETER // App Launch Prefetch (ALPF) // since 22H1
	ProcessAssignCpuPartitions,          // HANDLE
	ProcessPriorityClassEx,              // s: PROCESS_PRIORITY_CLASS_EX
	ProcessMembershipInformation,        // q: PROCESS_MEMBERSHIP_INFORMATION
	ProcessEffectiveIoPriority,          // q: IO_PRIORITY_HINT // 110
	ProcessEffectivePagePriority,        // q: ULONG
	ProcessSchedulerSharedData,          // SCHEDULER_SHARED_DATA_SLOT_INFORMATION // since 24H2
	ProcessSlistRollbackInformation,
	ProcessNetworkIoCounters,              // q: PROCESS_NETWORK_COUNTERS
	ProcessFindFirstThreadByTebValue,      // PROCESS_TEB_VALUE_INFORMATION
	ProcessEnclaveAddressSpaceRestriction, // since 25H2
	ProcessAvailableCpus,
	MaxProcessInfoClass
} PROCESSINFOCLASS;

typedef struct _KERNEL_CALLBACK_TABLE
{
	PVOID __fnCOPYDATA;
	PVOID __fnCOPYGLOBALDATA;
	PVOID __fnEMPTY1;
	PVOID __fnNCDESTROY;
	PVOID __fnDWORDOPTINLPMSG;
	PVOID __fnINOUTDRAG;
	PVOID __fnGETTEXTLENGTHS1;
	PVOID __fnINCNTOUTSTRING;
	PVOID __fnINCNTOUTSTRINGNULL;
	PVOID __fnINLPCOMPAREITEMSTRUCT;
	PVOID __fnINLPCREATESTRUCT;
	PVOID __fnINLPDELETEITEMSTRUCT;
	PVOID __fnINLPDRAWITEMSTRUCT;
	PVOID __fnPOPTINLPUINT1;
	PVOID __fnPOPTINLPUINT2;
	PVOID __fnINLPMDICREATESTRUCT;
	PVOID __fnINOUTLPMEASUREITEMSTRUCT;
	PVOID __fnINLPWINDOWPOS;
	PVOID __fnINOUTLPPOINT51;
	PVOID __fnINOUTLPSCROLLINFO;
	PVOID __fnINOUTLPRECT;
	PVOID __fnINOUTNCCALCSIZE;
	PVOID __fnINOUTLPPOINT52;
	PVOID __fnINPAINTCLIPBRD;
	PVOID __fnINSIZECLIPBRD;
	PVOID __fnINDESTROYCLIPBRD;
	PVOID __fnINSTRINGNULL1;
	PVOID __fnINSTRINGNULL2;
	PVOID __fnINDEVICECHANGE;
	PVOID __fnPOWERBROADCAST;
	PVOID __fnINLPUAHDRAWMENU1;
	PVOID __fnOPTOUTLPDWORDOPTOUTLPDWORD1;
	PVOID __fnOPTOUTLPDWORDOPTOUTLPDWORD2;
	PVOID __fnOUTDWORDINDWORD;
	PVOID __fnOUTLPRECT;
	PVOID __fnOUTSTRING;
	PVOID __fnPOPTINLPUINT3;
	PVOID __fnPOUTLPINT;
	PVOID __fnSENTDDEMSG;
	PVOID __fnINOUTSTYLECHANGE1;
	PVOID __fnHkINDWORD;
	PVOID __fnHkINLPCBTACTIVATESTRUCT;
	PVOID __fnHkINLPCBTCREATESTRUCT;
	PVOID __fnHkINLPDEBUGHOOKSTRUCT;
	PVOID __fnHkINLPMOUSEHOOKSTRUCTEX1;
	PVOID __fnHkINLPKBDLLHOOKSTRUCT;
	PVOID __fnHkINLPMSLLHOOKSTRUCT;
	PVOID __fnHkINLPMSG;
	PVOID __fnHkINLPRECT;
	PVOID __fnHkOPTINLPEVENTMSG;
	PVOID __xxxClientCallDelegateThread;
	PVOID __ClientCallDummyCallback1;
	PVOID __ClientCallDummyCallback2;
	PVOID __fnSHELLWINDOWMANAGEMENTCALLOUT;
	PVOID __fnSHELLWINDOWMANAGEMENTNOTIFY;
	PVOID __ClientCallDummyCallback3;
	PVOID __xxxClientCallDitThread;
	PVOID __xxxClientEnableMMCSS;
	PVOID __xxxClientUpdateDpi;
	PVOID __xxxClientExpandStringW;
	PVOID __ClientCopyDDEIn1;
	PVOID __ClientCopyDDEIn2;
	PVOID __ClientCopyDDEOut1;
	PVOID __ClientCopyDDEOut2;
	PVOID __ClientCopyImage;
	PVOID __ClientEventCallback;
	PVOID __ClientFindMnemChar;
	PVOID __ClientFreeDDEHandle;
	PVOID __ClientFreeLibrary;
	PVOID __ClientGetCharsetInfo;
	PVOID __ClientGetDDEFlags;
	PVOID __ClientGetDDEHookData;
	PVOID __ClientGetListboxString;
	PVOID __ClientGetMessageMPH;
	PVOID __ClientLoadImage;
	PVOID __ClientLoadLibrary;
	PVOID __ClientLoadMenu;
	PVOID __ClientLoadLocalT1Fonts;
	PVOID __ClientPSMTextOut;
	PVOID __ClientLpkDrawTextEx;
	PVOID __ClientExtTextOutW;
	PVOID __ClientGetTextExtentPointW;
	PVOID __ClientCharToWchar;
	PVOID __ClientAddFontResourceW;
	PVOID __ClientThreadSetup;
	PVOID __ClientDeliverUserApc;
	PVOID __ClientNoMemoryPopup;
	PVOID __ClientMonitorEnumProc;
	PVOID __ClientCallWinEventProc;
	PVOID __ClientWaitMessageExMPH;
	PVOID __ClientCallDummyCallback4;
	PVOID __ClientCallDummyCallback5;
	PVOID __ClientImmLoadLayout;
	PVOID __ClientImmProcessKey;
	PVOID __fnIMECONTROL;
	PVOID __fnINWPARAMDBCSCHAR;
	PVOID __fnGETTEXTLENGTHS2;
	PVOID __ClientCallDummyCallback6;
	PVOID __ClientLoadStringW;
	PVOID __ClientLoadOLE;
	PVOID __ClientRegisterDragDrop;
	PVOID __ClientRevokeDragDrop;
	PVOID __fnINOUTMENUGETOBJECT;
	PVOID __ClientPrinterThunk;
	PVOID __fnOUTLPCOMBOBOXINFO;
	PVOID __fnOUTLPSCROLLBARINFO;
	PVOID __fnINLPUAHDRAWMENU2;
	PVOID __fnINLPUAHDRAWMENUITEM;
	PVOID __fnINLPUAHDRAWMENU3;
	PVOID __fnINOUTLPUAHMEASUREMENUITEM;
	PVOID __fnINLPUAHDRAWMENU4;
	PVOID __fnOUTLPTITLEBARINFOEX;
	PVOID __fnTOUCH;
	PVOID __fnGESTURE;
	PVOID __fnPOPTINLPUINT4;
	PVOID __fnPOPTINLPUINT5;
	PVOID __xxxClientCallDefaultInputHandler;
	PVOID __fnEMPTY2;
	PVOID __ClientRimDevCallback;
	PVOID __xxxClientCallMinTouchHitTestingCallback;
	PVOID __ClientCallLocalMouseHooks;
	PVOID __xxxClientBroadcastThemeChange;
	PVOID __xxxClientCallDevCallbackSimple;
	PVOID __xxxClientAllocWindowClassExtraBytes;
	PVOID __xxxClientFreeWindowClassExtraBytes;
	PVOID __fnGETWINDOWDATA;
	PVOID __fnINOUTSTYLECHANGE2;
	PVOID __fnHkINLPMOUSEHOOKSTRUCTEX2;
	PVOID __xxxClientCallDefWindowProc;
	PVOID __fnSHELLSYNCDISPLAYCHANGED;
	PVOID __fnHkINLPCHARHOOKSTRUCT;
	PVOID __fnINTERCEPTEDWINDOWACTION;
	PVOID __xxxTooltipCallback;
	PVOID __xxxClientInitPSBInfo;
	PVOID __xxxClientDoScrollMenu;
	PVOID __xxxClientEndScroll;
	PVOID __xxxClientDrawSize;
	PVOID __xxxClientDrawScrollBar;
	PVOID __xxxClientHitTestScrollBar;
	PVOID __xxxClientTrackInit;
} KERNEL_CALLBACK_TABLE, *PKERNEL_CALLBACK_TABLE;

typedef struct _API_SET_NAMESPACE
{
	ULONG Version; // API_SET_SCHEMA_VERSION_V6
	ULONG Size;
	ULONG Flags; // API_SET_SCHEMA_FLAGS_*
	ULONG Count;
	ULONG EntryOffset; // to API_SET_NAMESPACE_ENTRY[Count], from this struct base
	ULONG HashOffset;  // to API_SET_HASH_ENTRY[Count], from this struct base
	ULONG HashFactor;
} API_SET_NAMESPACE, *PAPI_SET_NAMESPACE;

typedef struct _PEB
{
	//
	// The process was cloned with an inherited address space.
	//
	BOOLEAN InheritedAddressSpace;

	//
	// The process has image file execution options (IFEO).
	//
	BOOLEAN ReadImageFileExecOptions;

	//
	// The process has a debugger attached.
	//
	BOOLEAN BeingDebugged;

	union
	{
		BOOLEAN BitField;

		struct
		{
			BOOLEAN ImageUsesLargePages          : 1; // The process uses large image regions (4 MB).
			BOOLEAN IsProtectedProcess           : 1; // The process is a protected process.
			BOOLEAN IsImageDynamicallyRelocated  : 1; // The process image base address was relocated.
			BOOLEAN SkipPatchingUser32Forwarders : 1; // The process skipped forwarders for User32.dll functions. 1 for 64-bit, 0 for 32-bit.
			BOOLEAN IsPackagedProcess            : 1; // The process is a packaged store process (APPX/MSIX).
			BOOLEAN IsAppContainerProcess        : 1; // The process has an AppContainer token.
			BOOLEAN IsProtectedProcessLight      : 1; // The process is a protected process (light).
			BOOLEAN IsLongPathAwareProcess       : 1; // The process is long path aware.
		};
	};

	//
	// Handle to a mutex for synchronization.
	//
	HANDLE Mutant;

	//
	// Pointer to the base address of the process image.
	//
	PVOID ImageBaseAddress;

	//
	// Pointer to the process loader data.
	//
	PVOID Ldr;

	//
	// Pointer to the process parameters.
	//
	PVOID ProcessParameters;

	//
	// Reserved.
	//
	PVOID SubSystemData;

	//
	// Pointer to the process default heap.
	//
	PVOID ProcessHeap;

	//
	// Pointer to a critical section used to synchronize access to the PEB.
	//
	PRTL_CRITICAL_SECTION FastPebLock;

	//
	// Pointer to a singly linked list used by ATL.
	//
	PSLIST_HEADER AtlThunkSListPtr;

	//
	// Handle to the Image File Execution Options key.
	//
	HANDLE IFEOKey;

	//
	// Cross process flags.
	//
	union
	{
		ULONG CrossProcessFlags;

		struct
		{
			ULONG ProcessInJob               : 1; // The process is part of a job.
			ULONG ProcessInitializing        : 1; // The process is initializing.
			ULONG ProcessUsingVEH            : 1; // The process is using VEH.
			ULONG ProcessUsingVCH            : 1; // The process is using VCH.
			ULONG ProcessUsingFTH            : 1; // The process is using FTH.
			ULONG ProcessPreviouslyThrottled : 1; // The process was previously throttled.
			ULONG ProcessCurrentlyThrottled  : 1; // The process is currently throttled.
			ULONG ProcessImagesHotPatched    : 1; // The process images are hot patched. // RS5
			ULONG ReservedBits0              : 24;
		};
	};

	//
	// User32 KERNEL_CALLBACK_TABLE (ntuser.h)
	//
	union
	{
		PKERNEL_CALLBACK_TABLE KernelCallbackTable;
		PVOID                  UserSharedInfoPtr;
	};

	//
	// Reserved.
	//
	ULONG SystemReserved;

	//
	// Pointer to the Active Template Library (ATL) singly linked list (32-bit)
	//
	ULONG AtlThunkSListPtr32;

	//
	// Pointer to the API Set Schema.
	//
	PAPI_SET_NAMESPACE ApiSetMap;
} PEB, *PPEB;

typedef struct _API_SET_NAMESPACE_ENTRY
{
	ULONG Flags;      // API_SET_SCHEMA_ENTRY_FLAGS_*
	ULONG NameOffset; // to WCHAR[NameLength / sizeof(WCHAR)], from schema base
	ULONG NameLength;
	ULONG HashedLength;
	ULONG ValueOffset; // to API_SET_VALUE_ENTRY[ValueCount], from schema base
	ULONG ValueCount;
} API_SET_NAMESPACE_ENTRY, *PAPI_SET_NAMESPACE_ENTRY;

typedef struct _API_SET_VALUE_ENTRY
{
	ULONG Flags;
	ULONG NameOffset; // to WCHAR[NameLength / sizeof(WCHAR)], from schema base
	ULONG NameLength;
	ULONG ValueOffset; // to WCHAR[ValueLength / sizeof(WCHAR)], from schema base
	ULONG ValueLength;
} API_SET_VALUE_ENTRY, *PAPI_SET_VALUE_ENTRY;

typedef struct _PROCESS_BASIC_INFORMATION
{
	NTSTATUS  ExitStatus;                   // The exit status of the process. (GetExitCodeProcess)
	_PEB*     PebBaseAddress;               // A pointer to the process environment block (PEB) of the process.
	KAFFINITY AffinityMask;                 // The affinity mask of the process. (GetProcessAffinityMask) (deprecated)
	LONG      BasePriority;                 // The base priority of the process. (GetPriorityClass)
	HANDLE    UniqueProcessId;              // The unique identifier of the process. (GetProcessId)
	HANDLE    InheritedFromUniqueProcessId; // The unique identifier of the parent process.
} PROCESS_BASIC_INFORMATION, *PPROCESS_BASIC_INFORMATION;

typedef _Function_class_( PS_APC_ROUTINE )
VOID NTAPI PS_APC_ROUTINE(
_In_opt_ PVOID ApcArgument1,
_In_opt_ PVOID ApcArgument2,
_In_opt_ PVOID ApcArgument3
);

typedef PS_APC_ROUTINE* PPS_APC_ROUTINE;

typedef enum _OBJECT_INFORMATION_CLASS
{
	ObjectBasicInformation,         // q: OBJECT_BASIC_INFORMATION
	ObjectNameInformation,          // q: OBJECT_NAME_INFORMATION
	ObjectTypeInformation,          // q: OBJECT_TYPE_INFORMATION
	ObjectTypesInformation,         // q: OBJECT_TYPES_INFORMATION
	ObjectHandleFlagInformation,    // qs: OBJECT_HANDLE_FLAG_INFORMATION
	ObjectSessionInformation,       // s: void // change object session // (requires SeTcbPrivilege)
	ObjectSessionObjectInformation, // s: void // change object session // (requires SeTcbPrivilege)
	ObjectSetRefTraceInformation,   // since 25H2
	MaxObjectInfoClass
} OBJECT_INFORMATION_CLASS;

typedef struct _UNICODE_STRING
{
	USHORT                                                    Length;
	USHORT                                                    MaximumLength;
	_Field_size_bytes_part_opt_( MaximumLength, Length ) PWCH Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _OBJECT_TYPE_INFORMATION
{
	UNICODE_STRING  TypeName;
	ULONG           TotalNumberOfObjects;
	ULONG           TotalNumberOfHandles;
	ULONG           TotalPagedPoolUsage;
	ULONG           TotalNonPagedPoolUsage;
	ULONG           TotalNamePoolUsage;
	ULONG           TotalHandleTableUsage;
	ULONG           HighWaterNumberOfObjects;
	ULONG           HighWaterNumberOfHandles;
	ULONG           HighWaterPagedPoolUsage;
	ULONG           HighWaterNonPagedPoolUsage;
	ULONG           HighWaterNamePoolUsage;
	ULONG           HighWaterHandleTableUsage;
	ULONG           InvalidAttributes;
	GENERIC_MAPPING GenericMapping;
	ULONG           ValidAccessMask;
	BOOLEAN         SecurityRequired;
	BOOLEAN         MaintainHandleCount;
	UCHAR           TypeIndex; // since WINBLUE
	CHAR            ReservedByte;
	ULONG           PoolType;
	ULONG           DefaultPagedPoolCharge;
	ULONG           DefaultNonPagedPoolCharge;
} OBJECT_TYPE_INFORMATION, *POBJECT_TYPE_INFORMATION;

typedef struct _CLIENT_ID
{
	HANDLE UniqueProcess;
	HANDLE UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
{
	PVOID       Object;
	HANDLE      UniqueProcessId;
	HANDLE      HandleValue;
	ACCESS_MASK GrantedAccess;
	USHORT      CreatorBackTraceIndex;
	USHORT      ObjectTypeIndex;
	ULONG       HandleAttributes;
	ULONG       Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX, *PSYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX
{
	ULONG_PTR                                                         NumberOfHandles;
	ULONG_PTR                                                         Reserved;
	_Field_size_( NumberOfHandles ) SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[ 1 ];
} SYSTEM_HANDLE_INFORMATION_EX, *PSYSTEM_HANDLE_INFORMATION_EX;

typedef struct _OBJECT_ATTRIBUTES
{
	ULONG  Length;
	HANDLE RootDirectory;
	PVOID  ObjectName;
	ULONG  Attributes;
	PVOID  SecurityDescriptor;       // PSECURITY_DESCRIPTOR;
	PVOID  SecurityQualityOfService; // PSECURITY_QUALITY_OF_SERVICE
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _WORKER_FACTORY_BASIC_INFORMATION
{
	LARGE_INTEGER Timeout;
	LARGE_INTEGER RetryTimeout;
	LARGE_INTEGER IdleTimeout;
	BOOLEAN       Paused;
	BOOLEAN       TimerSet;
	BOOLEAN       QueuedToExWorker;
	BOOLEAN       MayCreate;
	BOOLEAN       CreateInProgress;
	BOOLEAN       InsertedIntoQueue;
	BOOLEAN       Shutdown;
	ULONG         BindingCount;
	ULONG         ThreadMinimum;
	ULONG         ThreadMaximum;
	ULONG         PendingWorkerCount;
	ULONG         WaitingWorkerCount;
	ULONG         TotalWorkerCount;
	ULONG         ReleaseCount;
	LONGLONG      InfiniteWaitGoal;
	PVOID         StartRoutine;
	PVOID         StartParameter;
	HANDLE        ProcessId;
	SIZE_T        StackReserve;
	SIZE_T        StackCommit;
	NTSTATUS      LastThreadCreationStatus;
} WORKER_FACTORY_BASIC_INFORMATION, *PWORKER_FACTORY_BASIC_INFORMATION;


typedef enum _WORKERFACTORYINFOCLASS
{
	WorkerFactoryTimeout,          // LARGE_INTEGER
	WorkerFactoryRetryTimeout,     // LARGE_INTEGER
	WorkerFactoryIdleTimeout,      // s: LARGE_INTEGER
	WorkerFactoryBindingCount,     // s: ULONG
	WorkerFactoryThreadMinimum,    // s: ULONG
	WorkerFactoryThreadMaximum,    // s: ULONG
	WorkerFactoryPaused,           // ULONG or BOOLEAN
	WorkerFactoryBasicInformation, // q: WORKER_FACTORY_BASIC_INFORMATION
	WorkerFactoryAdjustThreadGoal,
	WorkerFactoryCallbackType,
	WorkerFactoryStackInformation,   // 10
	WorkerFactoryThreadBasePriority, // s: ULONG
	WorkerFactoryTimeoutWaiters,     // s: ULONG, since THRESHOLD
	WorkerFactoryFlags,              // s: ULONG
	WorkerFactoryThreadSoftMaximum,  // s: ULONG
	WorkerFactoryThreadCpuSets,      // since REDSTONE5
	MaxWorkerFactoryInfoClass
} WORKERFACTORYINFOCLASS, *PWORKERFACTORYINFOCLASS;

typedef enum _SYSTEM_INFORMATION_CLASS
{
	SystemBasicInformation,                                // q: SYSTEM_BASIC_INFORMATION
	SystemProcessorInformation,                            // q: SYSTEM_PROCESSOR_INFORMATION
	SystemPerformanceInformation,                          // q: SYSTEM_PERFORMANCE_INFORMATION
	SystemTimeOfDayInformation,                            // q: SYSTEM_TIMEOFDAY_INFORMATION
	SystemPathInformation,                                 // q: not implemented
	SystemProcessInformation,                              // q: SYSTEM_PROCESS_INFORMATION
	SystemCallCountInformation,                            // q: SYSTEM_CALL_COUNT_INFORMATION
	SystemDeviceInformation,                               // q: SYSTEM_DEVICE_INFORMATION
	SystemProcessorPerformanceInformation,                 // q: SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION (EX in: USHORT ProcessorGroup)
	SystemFlagsInformation,                                // qs: SYSTEM_FLAGS_INFORMATION
	SystemCallTimeInformation,                             // q: SYSTEM_CALL_TIME_INFORMATION // not implemented // 10
	SystemModuleInformation,                               // q: RTL_PROCESS_MODULES
	SystemLocksInformation,                                // q: RTL_PROCESS_LOCKS
	SystemStackTraceInformation,                           // q: RTL_PROCESS_BACKTRACES
	SystemPagedPoolInformation,                            // q: not implemented
	SystemNonPagedPoolInformation,                         // q: not implemented
	SystemHandleInformation,                               // q: SYSTEM_HANDLE_INFORMATION
	SystemObjectInformation,                               // q: SYSTEM_OBJECTTYPE_INFORMATION mixed with SYSTEM_OBJECT_INFORMATION
	SystemPageFileInformation,                             // q: SYSTEM_PAGEFILE_INFORMATION
	SystemVdmInstemulInformation,                          // q: SYSTEM_VDM_INSTEMUL_INFO
	SystemVdmBopInformation,                               // q: not implemented // 20
	SystemFileCacheInformation,                            // qs: SYSTEM_FILECACHE_INFORMATION; s (requires SeIncreaseQuotaPrivilege) (info for WorkingSetTypeSystemCache)
	SystemPoolTagInformation,                              // q: SYSTEM_POOLTAG_INFORMATION
	SystemInterruptInformation,                            // q: SYSTEM_INTERRUPT_INFORMATION (EX in: USHORT ProcessorGroup)
	SystemDpcBehaviorInformation,                          // qs: SYSTEM_DPC_BEHAVIOR_INFORMATION; s: SYSTEM_DPC_BEHAVIOR_INFORMATION (requires SeLoadDriverPrivilege)
	SystemFullMemoryInformation,                           // q: SYSTEM_MEMORY_USAGE_INFORMATION // not implemented
	SystemLoadGdiDriverInformation,                        // s: (kernel-mode only)
	SystemUnloadGdiDriverInformation,                      // s: (kernel-mode only)
	SystemTimeAdjustmentInformation,                       // qs: SYSTEM_QUERY_TIME_ADJUST_INFORMATION; s: SYSTEM_SET_TIME_ADJUST_INFORMATION (requires SeSystemtimePrivilege)
	SystemSummaryMemoryInformation,                        // q: SYSTEM_MEMORY_USAGE_INFORMATION // not implemented
	SystemMirrorMemoryInformation,                         // qs: (requires license value "Kernel-MemoryMirroringSupported") (requires SeShutdownPrivilege) // 30
	SystemPerformanceTraceInformation,                     // qs: (type depends on EVENT_TRACE_INFORMATION_CLASS)
	SystemObsolete0,                                       // q: not implemented
	SystemExceptionInformation,                            // q: SYSTEM_EXCEPTION_INFORMATION
	SystemCrashDumpStateInformation,                       // s: SYSTEM_CRASH_DUMP_STATE_INFORMATION (requires SeDebugPrivilege)
	SystemKernelDebuggerInformation,                       // q: SYSTEM_KERNEL_DEBUGGER_INFORMATION
	SystemContextSwitchInformation,                        // q: SYSTEM_CONTEXT_SWITCH_INFORMATION
	SystemRegistryQuotaInformation,                        // qs: SYSTEM_REGISTRY_QUOTA_INFORMATION; s (requires SeIncreaseQuotaPrivilege)
	SystemExtendServiceTableInformation,                   // s: (requires SeLoadDriverPrivilege) // loads win32k only
	SystemPrioritySeparation,                              // s: (requires SeTcbPrivilege)
	SystemVerifierAddDriverInformation,                    // s: UNICODE_STRING (requires SeDebugPrivilege) // 40
	SystemVerifierRemoveDriverInformation,                 // s: UNICODE_STRING (requires SeDebugPrivilege)
	SystemProcessorIdleInformation,                        // q: SYSTEM_PROCESSOR_IDLE_INFORMATION (EX in: USHORT ProcessorGroup)
	SystemLegacyDriverInformation,                         // q: SYSTEM_LEGACY_DRIVER_INFORMATION
	SystemCurrentTimeZoneInformation,                      // qs: RTL_TIME_ZONE_INFORMATION
	SystemLookasideInformation,                            // q: SYSTEM_LOOKASIDE_INFORMATION
	SystemTimeSlipNotification,                            // s: HANDLE (NtCreateEvent) (requires SeSystemtimePrivilege)
	SystemSessionCreate,                                   // q: not implemented
	SystemSessionDetach,                                   // q: not implemented
	SystemSessionInformation,                              // q: not implemented (SYSTEM_SESSION_INFORMATION)
	SystemRangeStartInformation,                           // q: SYSTEM_RANGE_START_INFORMATION // 50
	SystemVerifierInformation,                             // qs: SYSTEM_VERIFIER_INFORMATION; s (requires SeDebugPrivilege)
	SystemVerifierThunkExtend,                             // qs: (kernel-mode only)
	SystemSessionProcessInformation,                       // q: SYSTEM_SESSION_PROCESS_INFORMATION
	SystemLoadGdiDriverInSystemSpace,                      // qs: SYSTEM_GDI_DRIVER_INFORMATION (kernel-mode only) (same as SystemLoadGdiDriverInformation)
	SystemNumaProcessorMap,                                // q: SYSTEM_NUMA_INFORMATION
	SystemPrefetcherInformation,                           // qs: PREFETCHER_INFORMATION // PfSnQueryPrefetcherInformation
	SystemExtendedProcessInformation,                      // q: SYSTEM_EXTENDED_PROCESS_INFORMATION
	SystemRecommendedSharedDataAlignment,                  // q: ULONG // KeGetRecommendedSharedDataAlignment
	SystemComPlusPackage,                                  // qs: ULONG
	SystemNumaAvailableMemory,                             // q: SYSTEM_NUMA_INFORMATION // 60
	SystemProcessorPowerInformation,                       // q: SYSTEM_PROCESSOR_POWER_INFORMATION (EX in: USHORT ProcessorGroup)
	SystemEmulationBasicInformation,                       // q: SYSTEM_BASIC_INFORMATION
	SystemEmulationProcessorInformation,                   // q: SYSTEM_PROCESSOR_INFORMATION
	SystemExtendedHandleInformation,                       // q: SYSTEM_HANDLE_INFORMATION_EX
	SystemLostDelayedWriteInformation,                     // q: ULONG
	SystemBigPoolInformation,                              // q: SYSTEM_BIGPOOL_INFORMATION
	SystemSessionPoolTagInformation,                       // q: SYSTEM_SESSION_POOLTAG_INFORMATION
	SystemSessionMappedViewInformation,                    // q: SYSTEM_SESSION_MAPPED_VIEW_INFORMATION
	SystemHotpatchInformation,                             // qs: SYSTEM_HOTPATCH_CODE_INFORMATION
	SystemObjectSecurityMode,                              // q: ULONG // 70
	SystemWatchdogTimerHandler,                            // s: SYSTEM_WATCHDOG_HANDLER_INFORMATION // (kernel-mode only)
	SystemWatchdogTimerInformation,                        // qs: out: SYSTEM_WATCHDOG_TIMER_INFORMATION (EX in: ULONG WATCHDOG_INFORMATION_CLASS) // NtQuerySystemInformationEx
	SystemLogicalProcessorInformation,                     // q: SYSTEM_LOGICAL_PROCESSOR_INFORMATION (EX in: USHORT ProcessorGroup) // NtQuerySystemInformationEx
	SystemWow64SharedInformationObsolete,                  // q: not implemented
	SystemRegisterFirmwareTableInformationHandler,         // s: SYSTEM_FIRMWARE_TABLE_HANDLER // (kernel-mode only)
	SystemFirmwareTableInformation,                        // q: SYSTEM_FIRMWARE_TABLE_INFORMATION
	SystemModuleInformationEx,                             // q: RTL_PROCESS_MODULE_INFORMATION_EX // since VISTA
	SystemVerifierTriageInformation,                       // q: not implemented
	SystemSuperfetchInformation,                           // qs: SUPERFETCH_INFORMATION // PfQuerySuperfetchInformation
	SystemMemoryListInformation,                           // q: SYSTEM_MEMORY_LIST_INFORMATION; s: SYSTEM_MEMORY_LIST_COMMAND (requires SeProfileSingleProcessPrivilege) // 80
	SystemFileCacheInformationEx,                          // q: SYSTEM_FILECACHE_INFORMATION; s (requires SeIncreaseQuotaPrivilege) (same as SystemFileCacheInformation)
	SystemThreadPriorityClientIdInformation,               // s: SYSTEM_THREAD_CID_PRIORITY_INFORMATION (requires SeIncreaseBasePriorityPrivilege) // NtQuerySystemInformationEx
	SystemProcessorIdleCycleTimeInformation,               // q: SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION[] (EX in: USHORT ProcessorGroup) // NtQuerySystemInformationEx
	SystemVerifierCancellationInformation,                 // q: SYSTEM_VERIFIER_CANCELLATION_INFORMATION // name:wow64:whNT32QuerySystemVerifierCancellationInformation
	SystemProcessorPowerInformationEx,                     // q: not implemented
	SystemRefTraceInformation,                             // qs: SYSTEM_REF_TRACE_INFORMATION // ObQueryRefTraceInformation
	SystemSpecialPoolInformation,                          // qs: SYSTEM_SPECIAL_POOL_INFORMATION (requires SeDebugPrivilege) // MmSpecialPoolTag, then MmSpecialPoolCatchOverruns != 0
	SystemProcessIdInformation,                            // q: SYSTEM_PROCESS_ID_INFORMATION
	SystemErrorPortInformation,                            // s: (requires SeTcbPrivilege)
	SystemBootEnvironmentInformation,                      // q: SYSTEM_BOOT_ENVIRONMENT_INFORMATION // 90
	SystemHypervisorInformation,                           // q: SYSTEM_HYPERVISOR_QUERY_INFORMATION
	SystemVerifierInformationEx,                           // qs: SYSTEM_VERIFIER_INFORMATION_EX
	SystemTimeZoneInformation,                             // qs: RTL_TIME_ZONE_INFORMATION (requires SeTimeZonePrivilege)
	SystemImageFileExecutionOptionsInformation,            // s: SYSTEM_IMAGE_FILE_EXECUTION_OPTIONS_INFORMATION (requires SeTcbPrivilege)
	SystemCoverageInformation,                             // q: COVERAGE_MODULES s: COVERAGE_MODULE_REQUEST // ExpCovQueryInformation (requires SeDebugPrivilege)
	SystemPrefetchPatchInformation,                        // q: SYSTEM_PREFETCH_PATCH_INFORMATION
	SystemVerifierFaultsInformation,                       // s: SYSTEM_VERIFIER_FAULTS_INFORMATION (requires SeDebugPrivilege)
	SystemSystemPartitionInformation,                      // q: SYSTEM_SYSTEM_PARTITION_INFORMATION
	SystemSystemDiskInformation,                           // q: SYSTEM_SYSTEM_DISK_INFORMATION
	SystemProcessorPerformanceDistribution,                // q: SYSTEM_PROCESSOR_PERFORMANCE_DISTRIBUTION (EX in: USHORT ProcessorGroup) // NtQuerySystemInformationEx // 100
	SystemNumaProximityNodeInformation,                    // qs: SYSTEM_NUMA_PROXIMITY_MAP
	SystemDynamicTimeZoneInformation,                      // qs: RTL_DYNAMIC_TIME_ZONE_INFORMATION (requires SeTimeZonePrivilege)
	SystemCodeIntegrityInformation,                        // q: SYSTEM_CODEINTEGRITY_INFORMATION // SeCodeIntegrityQueryInformation
	SystemProcessorMicrocodeUpdateInformation,             // s: SYSTEM_PROCESSOR_MICROCODE_UPDATE_INFORMATION (requires SeLoadDriverPrivilege)
	SystemProcessorBrandString,                            // q: CHAR[] // HaliQuerySystemInformation -> HalpGetProcessorBrandString, info class 23
	SystemVirtualAddressInformation,                       // q: SYSTEM_VA_LIST_INFORMATION[]; s: SYSTEM_VA_LIST_INFORMATION[] (requires SeIncreaseQuotaPrivilege) // MmQuerySystemVaInformation
	SystemLogicalProcessorAndGroupInformation,             // q: SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX (EX in: LOGICAL_PROCESSOR_RELATIONSHIP RelationshipType) // since WIN7 // NtQuerySystemInformationEx // KeQueryLogicalProcessorRelationship
	SystemProcessorCycleTimeInformation,                   // q: SYSTEM_PROCESSOR_CYCLE_TIME_INFORMATION[] (EX in: USHORT ProcessorGroup) // NtQuerySystemInformationEx
	SystemStoreInformation,                                // qs: SYSTEM_STORE_INFORMATION (requires SeProfileSingleProcessPrivilege) // SmQueryStoreInformation
	SystemRegistryAppendString,                            // s: SYSTEM_REGISTRY_APPEND_STRING_PARAMETERS // 110
	SystemAitSamplingValue,                                // s: ULONG (requires SeProfileSingleProcessPrivilege)
	SystemVhdBootInformation,                              // q: SYSTEM_VHD_BOOT_INFORMATION
	SystemCpuQuotaInformation,                             // qs: PS_CPU_QUOTA_QUERY_INFORMATION
	SystemNativeBasicInformation,                          // q: SYSTEM_BASIC_INFORMATION
	SystemErrorPortTimeouts,                               // q: SYSTEM_ERROR_PORT_TIMEOUTS
	SystemLowPriorityIoInformation,                        // q: SYSTEM_LOW_PRIORITY_IO_INFORMATION
	SystemTpmBootEntropyInformation,                       // q: BOOT_ENTROPY_NT_RESULT // ExQueryBootEntropyInformation
	SystemVerifierCountersInformation,                     // q: SYSTEM_VERIFIER_COUNTERS_INFORMATION
	SystemPagedPoolInformationEx,                          // q: SYSTEM_FILECACHE_INFORMATION; s (requires SeIncreaseQuotaPrivilege) (info for WorkingSetTypePagedPool)
	SystemSystemPtesInformationEx,                         // q: SYSTEM_FILECACHE_INFORMATION; s (requires SeIncreaseQuotaPrivilege) (info for WorkingSetTypeSystemPtes) // 120
	SystemNodeDistanceInformation,                         // q: USHORT[4*NumaNodes] // (EX in: USHORT NodeNumber) // NtQuerySystemInformationEx
	SystemAcpiAuditInformation,                            // q: SYSTEM_ACPI_AUDIT_INFORMATION // HaliQuerySystemInformation -> HalpAuditQueryResults, info class 26
	SystemBasicPerformanceInformation,                     // q: SYSTEM_BASIC_PERFORMANCE_INFORMATION // name:wow64:whNtQuerySystemInformation_SystemBasicPerformanceInformation
	SystemQueryPerformanceCounterInformation,              // q: SYSTEM_QUERY_PERFORMANCE_COUNTER_INFORMATION // since WIN7 SP1
	SystemSessionBigPoolInformation,                       // q: SYSTEM_SESSION_POOLTAG_INFORMATION // since WIN8
	SystemBootGraphicsInformation,                         // qs: SYSTEM_BOOT_GRAPHICS_INFORMATION (kernel-mode only)
	SystemScrubPhysicalMemoryInformation,                  // qs: MEMORY_SCRUB_INFORMATION
	SystemBadPageInformation,                              // q: SYSTEM_BAD_PAGE_INFORMATION
	SystemProcessorProfileControlArea,                     // qs: SYSTEM_PROCESSOR_PROFILE_CONTROL_AREA
	SystemCombinePhysicalMemoryInformation,                // s: MEMORY_COMBINE_INFORMATION, MEMORY_COMBINE_INFORMATION_EX, MEMORY_COMBINE_INFORMATION_EX2 // 130
	SystemEntropyInterruptTimingInformation,               // qs: SYSTEM_ENTROPY_TIMING_INFORMATION
	SystemConsoleInformation,                              // qs: SYSTEM_CONSOLE_INFORMATION // (requires SeLoadDriverPrivilege)
	SystemPlatformBinaryInformation,                       // q: SYSTEM_PLATFORM_BINARY_INFORMATION (requires SeTcbPrivilege)
	SystemPolicyInformation,                               // q: SYSTEM_POLICY_INFORMATION (Warbird/Encrypt/Decrypt/Execute)
	SystemHypervisorProcessorCountInformation,             // q: SYSTEM_HYPERVISOR_PROCESSOR_COUNT_INFORMATION
	SystemDeviceDataInformation,                           // q: SYSTEM_DEVICE_DATA_INFORMATION
	SystemDeviceDataEnumerationInformation,                // q: SYSTEM_DEVICE_DATA_INFORMATION
	SystemMemoryTopologyInformation,                       // q: SYSTEM_MEMORY_TOPOLOGY_INFORMATION
	SystemMemoryChannelInformation,                        // q: SYSTEM_MEMORY_CHANNEL_INFORMATION
	SystemBootLogoInformation,                             // q: SYSTEM_BOOT_LOGO_INFORMATION // 140
	SystemProcessorPerformanceInformationEx,               // q: SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_EX // (EX in: USHORT ProcessorGroup) // NtQuerySystemInformationEx // since WINBLUE
	SystemCriticalProcessErrorLogInformation,              // q: CRITICAL_PROCESS_EXCEPTION_DATA
	SystemSecureBootPolicyInformation,                     // q: SYSTEM_SECUREBOOT_POLICY_INFORMATION
	SystemPageFileInformationEx,                           // q: SYSTEM_PAGEFILE_INFORMATION_EX
	SystemSecureBootInformation,                           // q: SYSTEM_SECUREBOOT_INFORMATION
	SystemEntropyInterruptTimingRawInformation,            // qs: SYSTEM_ENTROPY_TIMING_INFORMATION
	SystemPortableWorkspaceEfiLauncherInformation,         // q: SYSTEM_PORTABLE_WORKSPACE_EFI_LAUNCHER_INFORMATION
	SystemFullProcessInformation,                          // q: SYSTEM_EXTENDED_PROCESS_INFORMATION with SYSTEM_PROCESS_INFORMATION_EXTENSION (requires admin)
	SystemKernelDebuggerInformationEx,                     // q: SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX
	SystemBootMetadataInformation,                         // q: (requires SeTcbPrivilege) // 150
	SystemSoftRebootInformation,                           // q: ULONG
	SystemElamCertificateInformation,                      // s: SYSTEM_ELAM_CERTIFICATE_INFORMATION
	SystemOfflineDumpConfigInformation,                    // q: OFFLINE_CRASHDUMP_CONFIGURATION_TABLE_V2
	SystemProcessorFeaturesInformation,                    // q: SYSTEM_PROCESSOR_FEATURES_INFORMATION
	SystemRegistryReconciliationInformation,               // s: NULL (requires admin) (flushes registry hives)
	SystemEdidInformation,                                 // q: SYSTEM_EDID_INFORMATION
	SystemManufacturingInformation,                        // q: SYSTEM_MANUFACTURING_INFORMATION // since THRESHOLD
	SystemEnergyEstimationConfigInformation,               // q: SYSTEM_ENERGY_ESTIMATION_CONFIG_INFORMATION
	SystemHypervisorDetailInformation,                     // q: SYSTEM_HYPERVISOR_DETAIL_INFORMATION
	SystemProcessorCycleStatsInformation,                  // q: SYSTEM_PROCESSOR_CYCLE_STATS_INFORMATION (EX in: USHORT ProcessorGroup) // NtQuerySystemInformationEx // 160
	SystemVmGenerationCountInformation,                    // s:
	SystemTrustedPlatformModuleInformation,                // q: SYSTEM_TPM_INFORMATION
	SystemKernelDebuggerFlags,                             // q: SYSTEM_KERNEL_DEBUGGER_FLAGS
	SystemCodeIntegrityPolicyInformation,                  // qs: SYSTEM_CODEINTEGRITYPOLICY_INFORMATION
	SystemIsolatedUserModeInformation,                     // q: SYSTEM_ISOLATED_USER_MODE_INFORMATION
	SystemHardwareSecurityTestInterfaceResultsInformation, // q:
	SystemSingleModuleInformation,                         // q: SYSTEM_SINGLE_MODULE_INFORMATION
	SystemAllowedCpuSetsInformation,                       // s: SYSTEM_WORKLOAD_ALLOWED_CPU_SET_INFORMATION
	SystemVsmProtectionInformation,                        // q: SYSTEM_VSM_PROTECTION_INFORMATION (previously SystemDmaProtectionInformation)
	SystemInterruptCpuSetsInformation,                     // q: SYSTEM_INTERRUPT_CPU_SET_INFORMATION // 170
	SystemSecureBootPolicyFullInformation,                 // q: SYSTEM_SECUREBOOT_POLICY_FULL_INFORMATION
	SystemCodeIntegrityPolicyFullInformation,              // q:
	SystemAffinitizedInterruptProcessorInformation,        // q: KAFFINITY_EX // (requires SeIncreaseBasePriorityPrivilege)
	SystemRootSiloInformation,                             // q: SYSTEM_ROOT_SILO_INFORMATION
	SystemCpuSetInformation,                               // q: SYSTEM_CPU_SET_INFORMATION // since THRESHOLD2
	SystemCpuSetTagInformation,                            // q: SYSTEM_CPU_SET_TAG_INFORMATION
	SystemWin32WerStartCallout,                            // s:
	SystemSecureKernelProfileInformation,                  // q: SYSTEM_SECURE_KERNEL_HYPERGUARD_PROFILE_INFORMATION
	SystemCodeIntegrityPlatformManifestInformation,        // q: SYSTEM_SECUREBOOT_PLATFORM_MANIFEST_INFORMATION // NtQuerySystemInformationEx // since REDSTONE
	SystemInterruptSteeringInformation,                    // q: in: SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT, out: SYSTEM_INTERRUPT_STEERING_INFORMATION_OUTPUT // NtQuerySystemInformationEx
	SystemSupportedProcessorArchitectures,                 // p: in opt: HANDLE, out: SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION[] // NtQuerySystemInformationEx // 180
	SystemMemoryUsageInformation,                          // q: SYSTEM_MEMORY_USAGE_INFORMATION
	SystemCodeIntegrityCertificateInformation,             // q: SYSTEM_CODEINTEGRITY_CERTIFICATE_INFORMATION
	SystemPhysicalMemoryInformation,                       // q: SYSTEM_PHYSICAL_MEMORY_INFORMATION // since REDSTONE2
	SystemControlFlowTransition,                           // qs: (Warbird/Encrypt/Decrypt/Execute)
	SystemKernelDebuggingAllowed,                          // s: ULONG
	SystemActivityModerationExeState,                      // s: SYSTEM_ACTIVITY_MODERATION_EXE_STATE
	SystemActivityModerationUserSettings,                  // q: SYSTEM_ACTIVITY_MODERATION_USER_SETTINGS
	SystemCodeIntegrityPoliciesFullInformation,            // qs: NtQuerySystemInformationEx
	SystemCodeIntegrityUnlockInformation,                  // q: SYSTEM_CODEINTEGRITY_UNLOCK_INFORMATION // 190
	SystemIntegrityQuotaInformation,                       // s: SYSTEM_INTEGRITY_QUOTA_INFORMATION (requires SeDebugPrivilege)
	SystemFlushInformation,                                // q: SYSTEM_FLUSH_INFORMATION
	SystemProcessorIdleMaskInformation,                    // q: ULONG_PTR[ActiveGroupCount] // since REDSTONE3
	SystemSecureDumpEncryptionInformation,                 // qs: NtQuerySystemInformationEx // (q: requires SeDebugPrivilege) (s: requires SeTcbPrivilege)
	SystemWriteConstraintInformation,                      // q: SYSTEM_WRITE_CONSTRAINT_INFORMATION
	SystemKernelVaShadowInformation,                       // q: SYSTEM_KERNEL_VA_SHADOW_INFORMATION
	SystemHypervisorSharedPageInformation,                 // q: SYSTEM_HYPERVISOR_SHARED_PAGE_INFORMATION // since REDSTONE4
	SystemFirmwareBootPerformanceInformation,              // q:
	SystemCodeIntegrityVerificationInformation,            // q: SYSTEM_CODEINTEGRITYVERIFICATION_INFORMATION
	SystemFirmwarePartitionInformation,                    // q: SYSTEM_FIRMWARE_PARTITION_INFORMATION // 200
	SystemSpeculationControlInformation,                   // q: SYSTEM_SPECULATION_CONTROL_INFORMATION // (CVE-2017-5715) REDSTONE3 and above.
	SystemDmaGuardPolicyInformation,                       // q: SYSTEM_DMA_GUARD_POLICY_INFORMATION
	SystemEnclaveLaunchControlInformation,                 // q: SYSTEM_ENCLAVE_LAUNCH_CONTROL_INFORMATION
	SystemWorkloadAllowedCpuSetsInformation,               // q: SYSTEM_WORKLOAD_ALLOWED_CPU_SET_INFORMATION // since REDSTONE5
	SystemCodeIntegrityUnlockModeInformation,              // q: SYSTEM_CODEINTEGRITY_UNLOCK_INFORMATION
	SystemLeapSecondInformation,                           // qs: SYSTEM_LEAP_SECOND_INFORMATION // (s: requires SeSystemtimePrivilege)
	SystemFlags2Information,                               // q: SYSTEM_FLAGS_INFORMATION // (s: requires SeDebugPrivilege)
	SystemSecurityModelInformation,                        // q: SYSTEM_SECURITY_MODEL_INFORMATION // since 19H1
	SystemCodeIntegritySyntheticCacheInformation,          // qs: NtQuerySystemInformationEx
	SystemFeatureConfigurationInformation,                 // q: in: SYSTEM_FEATURE_CONFIGURATION_QUERY, out: SYSTEM_FEATURE_CONFIGURATION_INFORMATION; s: SYSTEM_FEATURE_CONFIGURATION_UPDATE // NtQuerySystemInformationEx // since 20H1 // 210
	SystemFeatureConfigurationSectionInformation,          // q: in: SYSTEM_FEATURE_CONFIGURATION_SECTIONS_REQUEST, out: SYSTEM_FEATURE_CONFIGURATION_SECTIONS_INFORMATION // NtQuerySystemInformationEx
	SystemFeatureUsageSubscriptionInformation,             // q: SYSTEM_FEATURE_USAGE_SUBSCRIPTION_DETAILS; s: SYSTEM_FEATURE_USAGE_SUBSCRIPTION_UPDATE
	SystemSecureSpeculationControlInformation,             // q: SECURE_SPECULATION_CONTROL_INFORMATION
	SystemSpacesBootInformation,                           // qs: // since 20H2
	SystemFwRamdiskInformation,                            // q: SYSTEM_FIRMWARE_RAMDISK_INFORMATION
	SystemWheaIpmiHardwareInformation,                     // q:
	SystemDifSetRuleClassInformation,                      // s: SYSTEM_DIF_VOLATILE_INFORMATION (requires SeDebugPrivilege)
	SystemDifClearRuleClassInformation,                    // s: NULL (requires SeDebugPrivilege)
	SystemDifApplyPluginVerificationOnDriver,              // q: SYSTEM_DIF_PLUGIN_DRIVER_INFORMATION (requires SeDebugPrivilege)
	SystemDifRemovePluginVerificationOnDriver,             // q: SYSTEM_DIF_PLUGIN_DRIVER_INFORMATION (requires SeDebugPrivilege) // 220
	SystemShadowStackInformation,                          // q: SYSTEM_SHADOW_STACK_INFORMATION
	SystemBuildVersionInformation,                         // q: in: ULONG (LayerNumber), out: SYSTEM_BUILD_VERSION_INFORMATION // NtQuerySystemInformationEx
	SystemPoolLimitInformation,                            // q: SYSTEM_POOL_LIMIT_INFORMATION (requires SeIncreaseQuotaPrivilege) // NtQuerySystemInformationEx
	SystemCodeIntegrityAddDynamicStore,                    // q: CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners
	SystemCodeIntegrityClearDynamicStores,                 // q: CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners
	SystemDifPoolTrackingInformation,                      // s: SYSTEM_DIF_POOL_TRACKING_INFORMATION (requires SeDebugPrivilege)
	SystemPoolZeroingInformation,                          // q: SYSTEM_POOL_ZEROING_INFORMATION
	SystemDpcWatchdogInformation,                          // qs: SYSTEM_DPC_WATCHDOG_CONFIGURATION_INFORMATION
	SystemDpcWatchdogInformation2,                         // qs: SYSTEM_DPC_WATCHDOG_CONFIGURATION_INFORMATION_V2
	SystemSupportedProcessorArchitectures2,                // q: in opt: HANDLE, out: SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION[] // NtQuerySystemInformationEx // 230
	SystemSingleProcessorRelationshipInformation,          // q: SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX // (EX in: PROCESSOR_NUMBER Processor) // NtQuerySystemInformationEx
	SystemXfgCheckFailureInformation,                      // q: SYSTEM_XFG_FAILURE_INFORMATION
	SystemIommuStateInformation,                           // q: SYSTEM_IOMMU_STATE_INFORMATION // since 22H1
	SystemHypervisorMinrootInformation,                    // q: SYSTEM_HYPERVISOR_MINROOT_INFORMATION
	SystemHypervisorBootPagesInformation,                  // q: SYSTEM_HYPERVISOR_BOOT_PAGES_INFORMATION
	SystemPointerAuthInformation,                          // q: SYSTEM_POINTER_AUTH_INFORMATION
	SystemSecureKernelDebuggerInformation,                 // qs: NtQuerySystemInformationEx
	SystemOriginalImageFeatureInformation,                 // q: in: SYSTEM_ORIGINAL_IMAGE_FEATURE_INFORMATION_INPUT, out: SYSTEM_ORIGINAL_IMAGE_FEATURE_INFORMATION_OUTPUT // NtQuerySystemInformationEx
	SystemMemoryNumaInformation,                           // q: SYSTEM_MEMORY_NUMA_INFORMATION_INPUT, SYSTEM_MEMORY_NUMA_INFORMATION_OUTPUT // NtQuerySystemInformationEx
	SystemMemoryNumaPerformanceInformation,                // q: SYSTEM_MEMORY_NUMA_PERFORMANCE_INFORMATION_INPUT, SYSTEM_MEMORY_NUMA_PERFORMANCE_INFORMATION_OUTPUT // since 24H2 // 240
	SystemCodeIntegritySignedPoliciesFullInformation,      // qs: NtQuerySystemInformationEx
	SystemSecureCoreInformation,                           // qs: SystemSecureSecretsInformation
	SystemTrustedAppsRuntimeInformation,                   // q: SYSTEM_TRUSTEDAPPS_RUNTIME_INFORMATION
	SystemBadPageInformationEx,                            // q: SYSTEM_BAD_PAGE_INFORMATION
	SystemResourceDeadlockTimeout,                         // q: ULONG
	SystemBreakOnContextUnwindFailureInformation,          // q: ULONG (requires SeDebugPrivilege)
	SystemOslRamdiskInformation,                           // q: SYSTEM_OSL_RAMDISK_INFORMATION
	SystemCodeIntegrityPolicyManagementInformation,        // q: SYSTEM_CODEINTEGRITYPOLICY_MANAGEMENT // since 25H2
	SystemMemoryNumaCacheInformation,                      // q:
	SystemProcessorFeaturesBitMapInformation,              // q: // 250
	SystemRefTraceInformationEx,                           // q: SYSTEM_REF_TRACE_INFORMATION_EX
	SystemBasicProcessInformation,                         // q: SYSTEM_BASICPROCESS_INFORMATION
	SystemHandleCountInformation,                          // q: SYSTEM_HANDLECOUNT_INFORMATION
	SystemRuntimeAttestationReport,                        // q:
	SystemPoolTagInformation2,                             // q: SYSTEM_POOLTAG_INFORMATION2 // since 26H1
	MaxSystemInfoClass
} SYSTEM_INFORMATION_CLASS;

typedef _Function_class_( USER_THREAD_START_ROUTINE ) NTSTATUS NTAPI USER_THREAD_START_ROUTINE( _In_ PVOID ThreadParameter );
typedef USER_THREAD_START_ROUTINE*                                   PUSER_THREAD_START_ROUTINE;

typedef const OBJECT_ATTRIBUTES*   PCOBJECT_ATTRIBUTES;
typedef USER_THREAD_START_ROUTINE* PUSER_THREAD_START_ROUTINE;

typedef struct _PS_ATTRIBUTE
{
	ULONG_PTR Attribute;
	SIZE_T    Size;

	union
	{
		ULONG_PTR Value;
		PVOID     ValuePtr;
	};

	PSIZE_T ReturnLength;
} PS_ATTRIBUTE, *PPS_ATTRIBUTE;

_Struct_size_bytes_( TotalLength )
typedef struct _PS_ATTRIBUTE_LIST
{
	SIZE_T       TotalLength;
	PS_ATTRIBUTE Attributes[ 1 ];
} PS_ATTRIBUTE_LIST, *PPS_ATTRIBUTE_LIST;
