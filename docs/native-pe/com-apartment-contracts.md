# COM and OLE apartment state

The guest tracks apartment mode and COM and OLE nesting on each
emulated thread. `CoInitialize` requests an STA. `CoInitializeEx`
selects STA or MTA from the flags and rejects reserved arguments and
unknown bits. A repeated compatible COM call returns `S_FALSE`.
An incompatible mode returns `RPC_E_CHANGED_MODE` without changing
the current counts.

`OleInitialize` requests STA. Its first compatible use returns
`S_OK`, even when the thread already initialized COM as STA.
Subsequent OLE calls return `S_FALSE`. The two void teardown functions
balance their corresponding counts. A thread can select a different
mode after both counts reach zero, and retiring the thread drops its
apartment state.

The frozen initialization callbacks return success without tracking
mode or nesting. Its COM teardown callback does no work. The contained
controls cover two guest threads and verify independent apartment
state, input rejection, conflict recovery, and preserved last error.
This models the initialization contract. OLE facilities are outside
the scope of these controls.

See Microsoft's [COM initialization contract](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-coinitializeex)
and [OLE initialization contract](https://learn.microsoft.com/en-us/windows/win32/api/ole2/nf-ole2-oleinitialize).
