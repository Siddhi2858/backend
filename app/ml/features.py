import re
import json
import os
import subprocess
import tempfile


def extract_semgrep_features(code: str) -> dict:
    """
    Run a lightweight Semgrep static analysis on a code snippet via subprocess.

    Detects file language automatically (.py for Python, .c for C/C++).
    Falls back to {"num_issues": 0, "num_high_issues": 0} on any failure
    (Semgrep not installed, timeout, parse error, etc.) — never crashes.

    Returns:
        {
            "num_issues"     : int  - total findings reported by Semgrep
            "num_high_issues": int  - ERROR / WARNING severity findings
        }
    """
    fallback = {"num_issues": 0, "num_high_issues": 0}
    tmp_path = None

    if not code or not isinstance(code, str) or not code.strip():
        return fallback

    # Detect language for correct file extension — critical for Semgrep rules
    is_python = any(kw in code for kw in ("def ", "import ", "class ", "elif ", "print("))
    ext = ".py" if is_python else ".c"

    try:
        # Create temp file for snippet
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=ext, delete=False,
            encoding="utf-8", errors="replace"
        ) as tmp_file:
            tmp_file.write(code)
            tmp_path = tmp_file.name

        # Execute Semgrep using the exact command requested
        cmd = ["semgrep", "--config=p/security-audit", "--config=p/owasp-top-ten", "--json", tmp_path]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            encoding="utf-8",
            errors="replace",
        )

        if result.returncode in (0, 1):  # 0 = clean, 1 = findings
            data = json.loads(result.stdout or "{}")
            findings = data.get("results", [])
            num_issues = len(findings)
            num_high = sum(
                1 for f in findings
                if str(f.get("extra", {}).get("severity", "")).upper()
                in ("ERROR", "WARNING")
            )
            
            # Verification Log (Task 2)
            if num_issues > 0:
                print(f"Semgrep detected {num_issues} issues (High: {num_high})")
            
            return {"num_issues": num_issues, "num_high_issues": num_high}

    except Exception:
        # Safe fallback for any error (subprocess, json parse, etc.)
        pass
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    return fallback

def extract_advanced_features(code):
    import re
    return {
        "function_calls_count": len(re.findall(r"\w+\(", code)),
        "pointer_usage": code.count("*") + code.count("malloc"),
        "string_operations": len(re.findall(r"strcpy|strcat|sprintf", code)),
        "loop_count": len(re.findall(r"\bfor\b|\bwhile\b", code)),
        "condition_count": len(re.findall(r"\bif\b|\bswitch\b", code)),
        "input_validation": len(re.findall(r"sanitize|validate|escape", code)),
    }

def extract_features(code: str, semgrep_results: dict = None) -> dict:
    """
    Extract a numerical feature vector from a code snippet.

    Features (14 total):
        code_length               - total character count
        number_of_lines           - line count
        dangerous_functions_count - Python + C/C++ unsafe function calls
        sql_keywords_count        - SQL DML keyword occurrences
        input_handling_count      - user-input access patterns
        missing_validation        - heuristic: unvalidated input usage
        file_operations           - file read/write call count
        encoding_patterns         - base64 / encode / decode presence
        num_issues                - total Semgrep findings (0 if unavailable)
        num_high_issues           - high-severity Semgrep findings
        
        NEW (Task 6):
        function_calls_count      - occurrences of '('
        pointer_usage             - pointer '*' and memory allocation calls
        string_operations         - unsafe or common string function calls
        input_validation_patterns - occurrence of validate/check/ensure patterns
    """
    if not code or not isinstance(code, str):
        return {
            'code_length': 0,
            'number_of_lines': 0,
            'dangerous_functions_count': 0,
            'dangerous_functions_flag': 0,
            'sql_keywords_count': 0,
            'input_handling_count': 0,
            'missing_validation': 0,
            'file_operations': 0,
            'encoding_patterns': 0,
            'safe_code_score': 0,
            'function_calls_count': 0,
            'pointer_usage': 0,
            'string_operations': 0,
            'loop_count': 0,
            'condition_count': 0,
            'input_validation': 0,
            'complexity_score': 0,
        }

    # 1-2. Basic stats
    code_length = len(code)
    number_of_lines = code.count('\n') + 1 if code else 0

    # 3. Dangerous function detection (Python + C/C++)
    dangerous_funcs = [
        'eval', 'exec', 'os.system', 'subprocess', 'pickle.loads',
        'gets(', 'strcpy(', 'sprintf(', 'system(', 'scanf(', 'strcat(', 'memcpy(',
    ]
    dangerous_functions_count = sum(code.count(func) for func in dangerous_funcs)
    dangerous_functions_flag = 1 if dangerous_functions_count > 0 else 0

    # 4. SQL keywords
    sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE']
    sql_keywords_count = sum(
        len(re.findall(fr"\b{kw}\b", code, re.IGNORECASE)) for kw in sql_keywords
    )

    # 5. Input handling
    input_handling = ['input()', 'request.GET', 'request.POST', 'getenv(', 'argv[']
    input_handling_count = sum(code.count(inp) for inp in input_handling)

    # 6. Missing validation heuristic
    missing_validation = 0
    if ('request.GET' in code or 'request.POST' in code or 'input(' in code) and \
       ('replace' not in code and 'escape' not in code and 'sanitize' not in code):
        missing_validation = 1

    # 7. File operations
    file_ops = ['open(', '.read(', '.write(', 'fopen(', 'fwrite(', 'fread(']
    file_operations = sum(code.count(op) for op in file_ops)

    # 8. Encoding patterns
    encoding_patterns = 1 if 'base64' in code or '.encode(' in code or '.decode(' in code else 0

    # Safe code patterns (negative risk indicator)
    safe_patterns = [
        "try:", "except", "with open",
        "prepared_statement", "parametrize",
        "escape(", "sanitize(", "validate("
    ]
    safe_code_score = sum(code.count(p) for p in safe_patterns) * 4.5

    base_features = {
        'code_length': code_length,
        'number_of_lines': number_of_lines,
        'dangerous_functions_count': dangerous_functions_count,
        'dangerous_functions_flag': dangerous_functions_flag,
        'sql_keywords_count': sql_keywords_count,
        'input_handling_count': input_handling_count,
        'missing_validation': missing_validation,
        'file_operations': file_operations,
        'encoding_patterns': encoding_patterns,
        'safe_code_score': safe_code_score,
        # Semgrep features kept but not used as primary signal
        # 'num_issues': semgrep['num_issues'],
        # 'num_high_issues': semgrep['num_high_issues'],
    }

    advanced_features = extract_advanced_features(code)
    base_features.update(advanced_features)

    # Derived composite features (computed after advanced_features are merged)
    loop_count = base_features.get('loop_count', 0)
    condition_count = base_features.get('condition_count', 0)
    base_features['complexity_score'] = loop_count + condition_count

    return base_features

