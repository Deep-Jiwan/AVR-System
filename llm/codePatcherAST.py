"""
Code Patcher using AST Method

Applies security fixes to code by replacing functions or entire files
"""

import ast
import re
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple

# Add context_builder to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / 'context_builder'))
from parsers.code_fetcher import CodeFetcher


class CodePatcher:
    """Patches code files with security fixes"""
    
    def __init__(self, repo_path: str):
        """
        Initialize code patcher
        
        Args:
            repo_path: Path to repository
        """
        self.repo_path = Path(repo_path)
        self.code_fetcher = CodeFetcher(str(self.repo_path))
    
    def parse_fix_response(self, llm_response: str) -> Dict:
        """
        Parse LLM fix response to extract scope, explanation, and code
        
        Args:
            llm_response: Raw LLM response
        
        Returns:
            Dict with scope, explanation, and fixed_code
        """
        # Extract SCOPE
        scope_match = re.search(r'SCOPE:\s*(\w+)', llm_response, re.IGNORECASE)
        scope = scope_match.group(1).lower() if scope_match else "function"
        
        # Extract EXPLANATION
        explanation_match = re.search(r'EXPLANATION:\s*(.+?)(?=```|\n\n|$)', llm_response, re.IGNORECASE | re.DOTALL)
        explanation = explanation_match.group(1).strip() if explanation_match else "No explanation provided"
        
        # Extract code from markdown code blocks
        code_blocks = re.findall(r'```(?:python)?\n(.*?)```', llm_response, re.DOTALL)
        fixed_code = code_blocks[0].strip() if code_blocks else ""
        
        return {
            'scope': scope,
            'explanation': explanation,
            'fixed_code': fixed_code
        }
    
    def apply_fix(self, file_path: str, fix_data: Dict, finding_details: Dict) -> Tuple[bool, str]:
        """
        Apply fix to file based on scope
        
        Args:
            file_path: Relative path to file
            fix_data: Parsed fix data with scope and fixed_code
            finding_details: Finding details with line numbers
        
        Returns:
            (success: bool, message: str)
        """
        full_path = self.repo_path / file_path
        
        if not full_path.exists():
            return False, f"File not found: {full_path}"
        
        scope = fix_data['scope']
        fixed_code = fix_data['fixed_code']
        
        if scope == "line":
            return self._apply_line_scope(full_path, fixed_code, finding_details)
        elif scope == "function":
            return self._apply_function_scope(full_path, fixed_code, finding_details)
        elif scope == "section":
            return self._apply_section_scope(full_path, fixed_code, finding_details)
        else:
            return False, f"Unknown scope: {scope} (only 'line', 'function', and 'section' supported)"
    
    def _apply_file_scope(self, full_path: Path, fixed_code: str) -> Tuple[bool, str]:
        """Replace entire file with fixed code"""
        try:
            # Validate Python syntax
            ast.parse(fixed_code)
            
            # Write fixed file
            with open(full_path, 'w', encoding='utf-8') as f:
                f.write(fixed_code)
            
            return True, f"File replaced: {full_path.name}"
        except SyntaxError as e:
            return False, f"Syntax error in fixed code: {e}"
    
    def _apply_line_scope(self, full_path: Path, fixed_code: str, finding_details: Dict) -> Tuple[bool, str]:
        """Replace specific line(s) with fixed version (for simple replacements)"""
        try:
            # Read original file
            with open(full_path, 'r', encoding='utf-8') as f:
                original_content = f.read()
            
            lines = original_content.split('\n')
            start_line = finding_details.get('start_line', 1)
            end_line = finding_details.get('end_line', start_line)
            
            # Convert to 0-indexed
            start_idx = start_line - 1
            end_idx = end_line  # end_idx is exclusive
            
            # Check if line numbers are out of bounds (stale line numbers)
            if start_idx < 0 or end_idx > len(lines):
                print(f"  ⚠️  Line range {start_line}-{end_line} out of bounds (file has {len(lines)} lines)")
                print(f"  🔍 Attempting fuzzy match to find code location...")
                
                # Try fuzzy matching as fallback
                code_snippet = finding_details.get('code_snippet', '')
                if code_snippet:
                    file_path = finding_details.get('file_path', str(full_path.name))
                    match_result = self.code_fetcher.find_code_by_fuzzy_match(file_path, code_snippet)
                    
                    if match_result:
                        start_line, end_line = match_result
                        start_idx = start_line - 1
                        end_idx = end_line
                        print(f"  ✓ Found code at lines {start_line}-{end_line} using fuzzy matching")
                    else:
                        return False, f"Could not locate code using fuzzy matching (original line {start_line}-{end_line} out of bounds)"
                else:
                    return False, f"Line range {start_line}-{end_line} out of bounds (file has {len(lines)} lines) and no code snippet for fuzzy matching"
            
            # Get original indentation from the first line being replaced
            if start_idx < len(lines):
                original_line = lines[start_idx]
                original_indent = len(original_line) - len(original_line.lstrip())
            else:
                original_indent = 0
            
            # Apply same indentation to fixed code
            fixed_lines = fixed_code.split('\n')
            if original_indent > 0:
                indent_str = ' ' * original_indent
                fixed_lines = [indent_str + line if line.strip() else line for line in fixed_lines]
            
            # Replace the lines
            new_lines = lines[:start_idx] + fixed_lines + lines[end_idx:]
            new_content = '\n'.join(new_lines)
            
            # Validate syntax
            try:
                ast.parse(new_content)
            except SyntaxError as e:
                return False, f"Patched file has syntax errors: {e}"
            
            # Write patched file
            with open(full_path, 'w', encoding='utf-8') as f:
                f.write(new_content)
            
            return True, f"Line(s) {start_line}-{end_line} replaced in {full_path.name}"
        
        except Exception as e:
            return False, f"Error applying line fix: {str(e)}"
    
    def _apply_function_scope(self, full_path: Path, fixed_function: str, finding_details: Dict) -> Tuple[bool, str]:
        """Replace specific function with fixed version"""
        try:
            # Read original file
            with open(full_path, 'r', encoding='utf-8') as f:
                original_content = f.read()
            
            # Parse both original and fixed function
            try:
                original_tree = ast.parse(original_content)
            except SyntaxError as e:
                return False, f"Original file has syntax errors: {e}"
            
            try:
                fixed_tree = ast.parse(fixed_function)
            except SyntaxError as e:
                return False, f"Fixed function has syntax errors: {e}"
            
            # Extract function name from fixed code
            fixed_func_def = None
            for node in ast.walk(fixed_tree):
                if isinstance(node, ast.FunctionDef):
                    fixed_func_def = node
                    break
            
            # If no function definition, this might be module-level code
            if not fixed_func_def:
                return self._apply_module_scope(full_path, fixed_function, finding_details)
            
            function_name = fixed_func_def.name
            
            # **KEY FIX: Use function name to find current location (immune to line drift)**
            file_path = finding_details.get('file_path', str(full_path.name))
            function_result = self.code_fetcher.get_function_by_name(file_path, function_name)
            
            if not function_result:
                # Fallback: Try the old method (search from vulnerable line)
                print(f"  ⚠️  Could not find function '{function_name}' using AST, trying fallback...")
                return self._apply_function_scope_fallback(full_path, fixed_function, finding_details, function_name)
            
            decorator_start, function_end, original_function_code = function_result
            print(f"  ✓ Found function '{function_name}' at lines {decorator_start}-{function_end}")
            
            # Read current file (may have changed)
            with open(full_path, 'r', encoding='utf-8') as f:
                current_content = f.read()
            lines = current_content.split('\n')
            
            # Get original indentation
            function_line_idx = decorator_start - 1
            while function_line_idx < len(lines):
                line = lines[function_line_idx]
                if line.strip().startswith('def '):
                    function_indent = len(line) - len(line.lstrip())
                    break
                function_line_idx += 1
            else:
                function_indent = 0
            
            # Check if fixed function already includes decorators
            fixed_has_decorators = any(line.strip().startswith('@') for line in fixed_function.split('\n'))
            
            # Prepare replacement
            fixed_lines = fixed_function.split('\n')
            
            # If LLM didn't include decorators, preserve them from original
            if not fixed_has_decorators and decorator_start < function_line_idx + 1:
                # Extract original decorators
                original_decorators = lines[decorator_start - 1:function_line_idx]
                # Prepend decorators to fixed code
                fixed_lines = original_decorators + fixed_lines
            
            # Preserve original indentation
            if function_indent > 0 and not fixed_has_decorators:
                indent_str = ' ' * function_indent
                decorator_count = function_line_idx - (decorator_start - 1) if not fixed_has_decorators else 0
                fixed_lines = [
                    (line if i < decorator_count else (indent_str + line if line.strip() else line))
                    for i, line in enumerate(fixed_lines)
                ]
            
            # Reconstruct file - replace from decorator_start to function_end
            new_lines = lines[:decorator_start - 1] + fixed_lines + lines[function_end:]
            new_content = '\n'.join(new_lines)
            
            # Validate syntax
            try:
                ast.parse(new_content)
            except SyntaxError as e:
                return False, f"Patched file has syntax errors: {e}"
            
            # Write patched file
            with open(full_path, 'w', encoding='utf-8') as f:
                f.write(new_content)
            
            return True, f"Function '{function_name}' replaced in {full_path.name}"
        
        except Exception as e:
            return False, f"Error applying function fix: {str(e)}"
    
    def _apply_function_scope_fallback(self, full_path: Path, fixed_function: str, finding_details: Dict, function_name: str) -> Tuple[bool, str]:
        """Fallback method using original line-based search"""
        try:
            with open(full_path, 'r', encoding='utf-8') as f:
                original_content = f.read()
            
            lines = original_content.split('\n')
            
            # Find function start
            vulnerable_line = finding_details.get('start_line', 0)
            function_start = None
            function_indent = None
            decorator_start = None
            
            # Search backwards from vulnerable line to find function definition
            for i in range(vulnerable_line - 1, -1, -1):
                if i >= len(lines):
                    continue
                line = lines[i]
                # Check for function definition
                if line.strip().startswith('def ') and function_name in line:
                    function_start = i
                    function_indent = len(line) - len(line.lstrip())
                    
                    # Now search backwards from function def to find first decorator
                    decorator_start = function_start
                    for j in range(function_start - 1, -1, -1):
                        if j >= len(lines):
                            break
                        prev_line = lines[j]
                        if prev_line.strip().startswith('@'):
                            decorator_start = j
                        elif prev_line.strip() and not prev_line.strip().startswith('#'):
                            # Non-decorator, non-comment line - stop searching
                            break
                    break
            
            if function_start is None:
                return False, f"Could not find function '{function_name}' in file"
            
            # Find function end (next function or class at same indent level)
            function_end = len(lines)
            for i in range(function_start + 1, len(lines)):
                line = lines[i]
                if line.strip() and not line.strip().startswith('#'):
                    current_indent = len(line) - len(line.lstrip())
                    if current_indent <= function_indent and (line.strip().startswith('def ') or line.strip().startswith('class ') or line.strip().startswith('@')):
                        function_end = i
                        break
            
            # Check if fixed function already includes decorators
            fixed_has_decorators = any(line.strip().startswith('@') for line in fixed_function.split('\n'))
            
            # Prepare replacement
            fixed_lines = fixed_function.split('\n')
            
            # If LLM didn't include decorators, preserve them from original
            if not fixed_has_decorators and decorator_start is not None and decorator_start < function_start:
                # Extract original decorators
                original_decorators = lines[decorator_start:function_start]
                replace_start = decorator_start
                # Prepend decorators to fixed code
                fixed_lines = original_decorators + fixed_lines
            else:
                replace_start = decorator_start if decorator_start is not None else function_start
            
            # Preserve original indentation
            if function_indent > 0 and not fixed_has_decorators:
                # Add indentation to fixed code (but not to decorators if they were preserved)
                indent_str = ' ' * function_indent
                decorator_count = len(original_decorators) if (not fixed_has_decorators and decorator_start is not None) else 0
                fixed_lines = [
                    (line if i < decorator_count else (indent_str + line if line.strip() else line))
                    for i, line in enumerate(fixed_lines)
                ]
            
            # Reconstruct file - replace from decorator_start to function_end
            new_lines = lines[:replace_start] + fixed_lines + lines[function_end:]
            new_content = '\n'.join(new_lines)
            
            # Check for duplicate decorators in the result
            if fixed_has_decorators:
                # Count occurrences of key patterns to detect duplicates
                decorator_pattern = re.compile(r'@\w+\([^)]*\)')
                decorators_in_section = decorator_pattern.findall('\n'.join(new_lines[max(0, replace_start-5):min(len(new_lines), function_end+5)]))
                if len(decorators_in_section) != len(set(decorators_in_section)):
                    return False, f"Fix would create duplicate decorators. Fixed code should not include decorators if they already exist in original."
            
            # Validate syntax
            try:
                ast.parse(new_content)
            except SyntaxError as e:
                return False, f"Patched file has syntax errors: {e}"
            
            # Write patched file
            with open(full_path, 'w', encoding='utf-8') as f:
                f.write(new_content)
            
            return True, f"Function '{function_name}' replaced in {full_path.name}"
        
        except Exception as e:
            return False, f"Error applying function fix: {str(e)}"
    
    def _apply_section_scope(self, full_path: Path, fixed_section: str, finding_details: Dict) -> Tuple[bool, str]:
        """Replace section of code (fallback to function scope for now)"""
        # For simplicity, treat section same as function scope
        return self._apply_function_scope(full_path, fixed_section, finding_details)
    
    def _apply_module_scope(self, full_path: Path, fixed_code: str, finding_details: Dict) -> Tuple[bool, str]:
        """Replace module-level code (non-function statements)"""
        try:
            # Read original file
            with open(full_path, 'r', encoding='utf-8') as f:
                original_content = f.read()
            
            # Validate syntax of fixed code
            try:
                ast.parse(fixed_code)
            except SyntaxError as e:
                return False, f"Fixed code has syntax errors: {e}"
            
            lines = original_content.split('\n')
            start_line = finding_details.get('start_line', 1)
            end_line = finding_details.get('end_line', start_line)
            
            # Convert to 0-indexed
            start_idx = start_line - 1
            end_idx = end_line
            
            # Detect if we're in a __main__ block to prevent nested duplicates
            is_in_main_block = False
            main_block_start = None
            for idx, line in enumerate(lines):
                if "if __name__ == '__main__'" in line or 'if __name__ == "__main__"' in line:
                    is_in_main_block = True
                    main_block_start = idx
                    break
            
            # Handle out-of-range line numbers (can happen when previous fixes shift lines)
            if start_idx < 0 or end_idx > len(lines):
                # Try to find the vulnerable code pattern
                finding = finding_details.get('finding', {})
                sast = finding.get('sast', {})
                vulnerable_code = sast.get('vulnerable_code', '')
                
                if vulnerable_code:
                    # Extract the actual vulnerable line (marked with →)
                    vuln_lines = [line for line in vulnerable_code.split('\n') if '→' in line or '|' in line]
                    if vuln_lines:
                        # Get the code after the line number
                        for vline in vuln_lines:
                            if '|' in vline:
                                code_part = vline.split('|', 1)[-1].strip()
                                if code_part and '→' not in code_part:
                                    # Search for this pattern in the file
                                    for idx, line in enumerate(lines):
                                        if code_part in line.strip():
                                            start_idx = idx
                                            end_idx = idx + 1
                                            start_line = idx + 1
                                            end_line = idx + 1
                                            print(f"    📍 Found vulnerable code at line {start_line} (originally {finding_details.get('start_line')})")
                                            break
                                    if start_idx < len(lines) and end_idx <= len(lines):
                                        break
                
                # If still out of range, return error
                if start_idx < 0 or end_idx > len(lines):
                    return False, f"Line range {start_line}-{end_line} out of bounds (file has {len(lines)} lines). Code may have shifted due to previous fixes."
            
            # Get the indentation of the original code
            original_line = lines[start_idx] if start_idx < len(lines) else ""
            original_indent = len(original_line) - len(original_line.lstrip())
            
            # Apply same indentation to fixed code
            fixed_lines = fixed_code.split('\n')
            if original_indent > 0 and fixed_lines:
                indent_str = ' ' * original_indent
                fixed_lines = [indent_str + line if line.strip() else line for line in fixed_lines]
            
            # Check if fixed code would create duplicates
            fixed_code_lower = fixed_code.lower().strip()
            
            # For __main__ blocks, expand replacement range to entire block
            if is_in_main_block and main_block_start is not None:
                # Check if fixed code contains another __main__ block
                if "if __name__" in fixed_code_lower:
                    # Find the end of the existing main block
                    main_block_end = len(lines)
                    main_indent = len(lines[main_block_start]) - len(lines[main_block_start].lstrip())
                    for idx in range(main_block_start + 1, len(lines)):
                        line = lines[idx]
                        if line.strip() and not line.strip().startswith('#'):
                            curr_indent = len(line) - len(line.lstrip())
                            if curr_indent <= main_indent:
                                main_block_end = idx
                                break
                    # Replace entire main block instead of just vulnerable line
                    start_idx = main_block_start
                    end_idx = main_block_end
                    print(f"    📍 Replacing entire __main__ block (lines {main_block_start+1}-{main_block_end}) to prevent nesting")
            
            # Replace the lines
            new_lines = lines[:start_idx] + fixed_lines + lines[end_idx:]
            new_content = '\n'.join(new_lines)
            
            # Check for duplicate patterns ONLY in the replaced section
            replaced_section_start = max(0, start_idx - 10)
            replaced_section_end = min(len(new_lines), start_idx + len(fixed_lines) + 10)
            replaced_section = '\n'.join(new_lines[replaced_section_start:replaced_section_end])
            
            duplicate_patterns = [
                r'if __name__ == [\'"]__main__[\'"].*if __name__ == [\'"]__main__[\'"]',  # Nested main blocks
                r'(debug\s*=\s*True.*\n.*debug\s*=\s*True)',  # Multiple debug=True in section
            ]
            
            for pattern in duplicate_patterns:
                if re.search(pattern, replaced_section, re.DOTALL | re.IGNORECASE):
                    return False, f"Fix would create duplicate code blocks in replaced section. Pattern: {pattern[:50]}..."
            
            # Validate syntax of patched file
            try:
                ast.parse(new_content)
            except SyntaxError as e:
                return False, f"Patched file has syntax errors: {e}"
            
            # Write patched file
            with open(full_path, 'w', encoding='utf-8') as f:
                f.write(new_content)
            
            return True, f"Module-level code replaced at lines {start_line}-{end_line} in {full_path.name}"
        
        except Exception as e:
            return False, f"Error applying module-level fix: {str(e)}"

