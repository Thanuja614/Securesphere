from app.engines.static_file_analyzer import identify_file_type

def test_plain_text_script_type() -> None:
    assert identify_file_type(b'echo hello world\n') == 'Plain Text / Script'
