//! Python bindings for `xanalyzer/strscan.py`: generated from the signatures in `port.rs` by rust-anything.
//! Regenerate with `rust-anything refresh` after changing them.

#![allow(clippy::too_many_arguments)]

use pyo3::prelude::*;

pub mod js;
pub mod port;
pub mod pyconv;
pub mod pynum;

#[allow(unused_imports)]
use pynum::Num;

fn error(message: String) -> PyErr {
    use pyo3::exceptions as e;
    /// `Err("Kind: text")` for a `Kind` the match below does not know: a built-in exception's name or
    /// `package.module.Class`, called with the text. None when it names no `Exception` subclass or the
    /// class cannot be made from the text alone (its constructor takes more arguments).
    fn named_error(kind: &str, text: &str) -> Option<PyErr> {
        Python::attach(|py| {
            // Each dotted part must be a Python identifier, by Python's own rules (`str.isidentifier`).
            let identifier = |part: &str| {
                pyo3::types::PyString::new(py, part)
                    .call_method0("isidentifier")
                    .and_then(|ok| ok.extract::<bool>())
                    .unwrap_or(false)
            };
            if !kind.split('.').all(identifier) {
                return None;
            }
            let (module, name) = kind.rsplit_once('.').unwrap_or(("builtins", kind));
            let class = py.import(module).ok()?.getattr(name).ok()?;
            let class = class.cast_into::<pyo3::types::PyType>().ok()?;
            if !class
                .is_subclass_of::<pyo3::exceptions::PyException>()
                .ok()?
            {
                return None;
            }
            let value = class.call1((text,)).ok()?;
            if !value.is_instance(&class).ok()? {
                return None;
            }
            Some(PyErr::from_value(value))
        })
    }
    let (kind, text) = message.split_once(": ").unwrap_or(("", message.as_str()));
    let text = text.to_string();
    match kind {
        "TypeError" => e::PyTypeError::new_err(text),
        "KeyError" => e::PyKeyError::new_err(text),
        "IndexError" => e::PyIndexError::new_err(text),
        "OverflowError" => e::PyOverflowError::new_err(text),
        "ZeroDivisionError" => e::PyZeroDivisionError::new_err(text),
        "AttributeError" => e::PyAttributeError::new_err(text),
        "RuntimeError" => e::PyRuntimeError::new_err(text),
        "NotImplementedError" => e::PyNotImplementedError::new_err(text),
        "LookupError" => e::PyLookupError::new_err(text),
        "ArithmeticError" => e::PyArithmeticError::new_err(text),
        "UnicodeError" => e::PyUnicodeError::new_err(text),
        "ValueError" => e::PyValueError::new_err(text),
        _ => named_error(kind, &text).unwrap_or_else(|| e::PyValueError::new_err(message)),
    }
}

fn find_strs_inner(content: Bound<'_, PyAny>, minstrlen: i64) -> Result<Vec<Vec<u8>>, String> {
    let content: Vec<u8> = crate::pyconv::FromPy::from_py(&content)?;
    let out = port::find_strs(&content, minstrlen)?;
    Ok(out)
}

/// `find_strs`.
#[pyfunction]
#[pyo3(name = "find_strs", signature = (content, minstrlen=4))]
fn find_strs(py: Python<'_>, content: Bound<'_, PyAny>, minstrlen: i64) -> PyResult<Py<PyAny>> {
    find_strs_inner(content, minstrlen)
        .map_err(error)
        .and_then(|v| crate::pyconv::ToPy::to_py(&v, py))
}

fn find_wide_strs_inner(content: Bound<'_, PyAny>, minstrlen: i64) -> Result<Vec<Vec<u8>>, String> {
    let content: Vec<u8> = crate::pyconv::FromPy::from_py(&content)?;
    let out = port::find_wide_strs(&content, minstrlen)?;
    Ok(out)
}

/// `find_wide_strs`.
#[pyfunction]
#[pyo3(name = "find_wide_strs", signature = (content, minstrlen=4))]
fn find_wide_strs(
    py: Python<'_>,
    content: Bound<'_, PyAny>,
    minstrlen: i64,
) -> PyResult<Py<PyAny>> {
    find_wide_strs_inner(content, minstrlen)
        .map_err(error)
        .and_then(|v| crate::pyconv::ToPy::to_py(&v, py))
}

fn find_special_strs_inner(content: Bound<'_, PyAny>) -> Result<Vec<Vec<u8>>, String> {
    let content: Vec<u8> = crate::pyconv::FromPy::from_py(&content)?;
    let out = port::find_special_strs(&content)?;
    Ok(out)
}

/// `find_special_strs`.
#[pyfunction]
#[pyo3(name = "find_special_strs", signature = (content))]
fn find_special_strs(py: Python<'_>, content: Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    find_special_strs_inner(content)
        .map_err(error)
        .and_then(|v| crate::pyconv::ToPy::to_py(&v, py))
}

fn find_special_wide_strs_inner(content: Bound<'_, PyAny>) -> Result<Vec<Vec<u8>>, String> {
    let content: Vec<u8> = crate::pyconv::FromPy::from_py(&content)?;
    let out = port::find_special_wide_strs(&content)?;
    Ok(out)
}

/// `find_special_wide_strs`.
#[pyfunction]
#[pyo3(name = "find_special_wide_strs", signature = (content))]
fn find_special_wide_strs(py: Python<'_>, content: Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    find_special_wide_strs_inner(content)
        .map_err(error)
        .and_then(|v| crate::pyconv::ToPy::to_py(&v, py))
}

fn windows_style_file_size_inner(tmp_size: Bound<'_, PyAny>) -> Result<String, String> {
    let tmp_size: Num = crate::pyconv::FromPy::from_py(&tmp_size)?;
    let out = port::windows_style_file_size(tmp_size)?;
    Ok(out)
}

/// `windows_style_file_size`.
#[pyfunction]
#[pyo3(name = "windows_style_file_size", signature = (tmp_size))]
fn windows_style_file_size(tmp_size: Bound<'_, PyAny>) -> PyResult<String> {
    windows_style_file_size_inner(tmp_size).map_err(error)
}

#[pymodule]
#[pyo3(name = "_native")]
fn native_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(find_strs, m)?)?;
    m.add_function(wrap_pyfunction!(find_wide_strs, m)?)?;
    m.add_function(wrap_pyfunction!(find_special_strs, m)?)?;
    m.add_function(wrap_pyfunction!(find_special_wide_strs, m)?)?;
    m.add_function(wrap_pyfunction!(windows_style_file_size, m)?)?;
    Ok(())
}
