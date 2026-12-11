// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//! Test-only scan engine returning caller-controlled data. It stands in for
//! Postgres (`platform: postgres`) so check tests get the Postgres result.

use std::cell::RefCell;

use anyhow::{Result, bail};

use super::{ScanData, ScanEngine};
use crate::config::SubTask;

thread_local! {
    static DATA: RefCell<ScanData> = RefCell::new(ScanData::default());
    static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Sets the [`ScanData`] the mock engine returns from `fetch_data`.
pub(crate) fn set_data(data: ScanData) {
    DATA.with(|d| *d.borrow_mut() = data);
}

/// Sets the warnings the mock engine reports from `fetch_data`.
pub(crate) fn set_warnings(warnings: Vec<String>) {
    WARNINGS.with(|w| *w.borrow_mut() = warnings);
}

/// Makes `fetch_data` fail with `error` (after reporting its warnings), or
/// succeed again with `None`.
pub(crate) fn set_error(error: Option<String>) {
    ERROR.with(|e| *e.borrow_mut() = error);
}

pub(super) struct MockEngine;
pub(super) const ENGINE: MockEngine = MockEngine;

impl ScanEngine for MockEngine {
    fn name(&self) -> &'static str {
        "postgres"
    }

    fn fetch_data(&self, _sub_task: &SubTask, warnings: &mut Vec<String>) -> Result<ScanData> {
        warnings.extend(WARNINGS.with(|w| w.borrow().clone()));
        if let Some(error) = ERROR.with(|e| e.borrow().clone()) {
            bail!(error);
        }
        Ok(DATA.with(|d| d.borrow().clone()))
    }
}
