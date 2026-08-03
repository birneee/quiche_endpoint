pub struct EndpointConfig<TAppData = ()> {
    pub ignore_pacing: bool,
    pub ignore_quantum: bool,
    /// Qlog setup is called for every connection, with the `Endpoint`'s
    /// `TAppData` passed through so the setup can read e.g. a configured
    /// qlog directory from it instead of process environment state.
    /// By default a qlog file is creaded
    /// if QLOGDIR environment variable is set.
    #[cfg(feature = "qlog")]
    pub setup_qlog: fn(&mut crate::quiche::Connection, &str, &crate::quiche::ConnectionId, &TAppData),
}

impl<TAppData> Default for EndpointConfig<TAppData> {
    fn default() -> Self {
        Self {
            ignore_pacing: Default::default(),
            ignore_quantum: Default::default(),
            #[cfg(feature = "qlog")]
            setup_qlog: crate::default_setup_qlog
        }
    }
}
