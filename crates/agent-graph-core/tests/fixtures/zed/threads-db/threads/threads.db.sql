-- Zed agent threads store (~/.local/share/zed/threads/threads.db), schema as Zed creates it.
-- Zed writes `data` as zstd-compressed JSON (data_type 'zstd') and still reads plain JSON
-- (data_type 'json'). Thread 1 is stored as JSON so it stays reviewable here; thread 2 is a
-- zstd frame (one stored block, no compression) holding the JSON shown in the comment below.
CREATE TABLE threads (
    id TEXT PRIMARY KEY,
    summary TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    data_type TEXT NOT NULL,
    data BLOB NOT NULL
);

INSERT INTO threads (id, summary, updated_at, data_type, data) VALUES (
    'b7d3f1e0-2a4c-4e6b-9c8d-1f0e2d3c4b5a',
    'Add checked_div helper',
    '2026-11-03T09:15:10Z',
    'json',
    CAST('{
  "title": "Add checked_div helper",
  "messages": [
    {
      "User": {
        "id": "a0c1e2f3-0000-4000-8000-000000000001",
        "content": [
          {
            "Text": "Add a checked_div helper to src/lib.rs that returns None on division by zero"
          }
        ]
      }
    },
    {
      "Agent": {
        "content": [
          {
            "Text": "I''ll read the file, then add the helper."
          },
          {
            "ToolUse": {
              "id": "toolu_01ZedRead",
              "name": "read_file",
              "raw_input": "{\"path\": \"demo-repo/src/lib.rs\"}",
              "input": {
                "path": "demo-repo/src/lib.rs"
              },
              "is_input_complete": true
            }
          },
          {
            "ToolUse": {
              "id": "toolu_02ZedEdit",
              "name": "edit_file",
              "raw_input": "{\"path\": \"demo-repo/src/lib.rs\", \"mode\": \"edit\", \"display_description\": \"Add checked_div\"}",
              "input": {
                "path": "demo-repo/src/lib.rs",
                "mode": "edit",
                "display_description": "Add checked_div"
              },
              "is_input_complete": true
            }
          },
          {
            "Text": "Added `checked_div` above `div`."
          }
        ],
        "tool_results": {
          "toolu_01ZedRead": {
            "tool_use_id": "toolu_01ZedRead",
            "tool_name": "read_file",
            "is_error": false,
            "content": {
              "Text": "pub fn div(a: i64, b: i64) -> i64 {\n    a / b\n}"
            },
            "output": null
          },
          "toolu_02ZedEdit": {
            "tool_use_id": "toolu_02ZedEdit",
            "tool_name": "edit_file",
            "is_error": false,
            "content": {
              "Text": "Edited demo-repo/src/lib.rs"
            },
            "output": null
          }
        },
        "reasoning_details": null
      }
    }
  ],
  "updated_at": "2026-11-03T09:15:10Z",
  "detailed_summary": null,
  "initial_project_snapshot": {
    "worktree_snapshots": [
      {
        "worktree_path": "/work/demo-repo",
        "git_state": {
          "remote_url": null,
          "head_sha": "3f9a1c2",
          "current_branch": "main",
          "diff": null
        }
      }
    ],
    "unsaved_buffer_paths": [],
    "timestamp": "2026-11-03T09:15:10Z"
  },
  "cumulative_token_usage": {
    "input_tokens": 5120,
    "output_tokens": 240,
    "cache_creation_input_tokens": 0,
    "cache_read_input_tokens": 3900
  },
  "request_token_usage": {},
  "model": {
    "provider": "anthropic",
    "model": "claude-sonnet-4-5"
  },
  "completion_mode": "normal",
  "profile": "write",
  "version": "0.3.0"
}' AS BLOB)
);

-- Thread 2 data, decompressed:
-- {
--   "title": "Run the test suite",
--   "messages": [
--     {
--       "User": {
--         "id": "a0c1e2f3-0000-4000-8000-000000000001",
--         "content": [
--           {
--             "Text": "Run cargo test"
--           }
--         ]
--       }
--     },
--     {
--       "Agent": {
--         "content": [
--           {
--             "ToolUse": {
--               "id": "toolu_03ZedTerm",
--               "name": "terminal",
--               "raw_input": "{\"command\": \"cargo test --lib\", \"cd\": \"demo-repo\"}",
--               "input": {
--                 "command": "cargo test --lib",
--                 "cd": "demo-repo"
--               },
--               "is_input_complete": true
--             }
--           },
--           {
--             "Text": "6 tests passed."
--           }
--         ],
--         "tool_results": {
--           "toolu_03ZedTerm": {
--             "tool_use_id": "toolu_03ZedTerm",
--             "tool_name": "terminal",
--             "is_error": false,
--             "content": {
--               "Text": "test result: ok. 6 passed; 0 failed"
--             },
--             "output": null
--           }
--         },
--         "reasoning_details": null
--       }
--     }
--   ],
--   "updated_at": "2026-11-04T15:03:30Z",
--   "detailed_summary": null,
--   "initial_project_snapshot": {
--     "worktree_snapshots": [
--       {
--         "worktree_path": "/work/demo-repo",
--         "git_state": {
--           "remote_url": null,
--           "head_sha": "3f9a1c2",
--           "current_branch": "main",
--           "diff": null
--         }
--       }
--     ],
--     "unsaved_buffer_paths": [],
--     "timestamp": "2026-11-04T15:03:30Z"
--   },
--   "cumulative_token_usage": {
--     "input_tokens": 1800,
--     "output_tokens": 22,
--     "cache_creation_input_tokens": 0,
--     "cache_read_input_tokens": 0
--   },
--   "request_token_usage": {},
--   "model": {
--     "provider": "anthropic",
--     "model": "claude-sonnet-4-5"
--   },
--   "completion_mode": "normal",
--   "profile": "write",
--   "version": "0.3.0"
-- }
INSERT INTO threads (id, summary, updated_at, data_type, data) VALUES (
    'e1f2a3b4-5c6d-4e7f-8091-a2b3c4d5e6f7',
    'Run the test suite',
    '2026-11-04T15:03:30Z',
    'zstd',
    X'28B52FFD609603B124007B227469746C65223A2252756E207468652074657374207375697465222C226D65737361676573223A5B7B2255736572223A7B226964223A2261306331653266332D303030302D343030302D383030302D303030303030303030303031222C22636F6E74656E74223A5B7B2254657874223A2252756E20636172676F2074657374227D5D7D7D2C7B224167656E74223A7B22636F6E74656E74223A5B7B22546F6F6C557365223A7B226964223A22746F6F6C755F30335A65645465726D222C226E616D65223A227465726D696E616C222C227261775F696E707574223A227B5C22636F6D6D616E645C223A205C22636172676F2074657374202D2D6C69625C222C205C2263645C223A205C2264656D6F2D7265706F5C227D222C22696E707574223A7B22636F6D6D616E64223A22636172676F2074657374202D2D6C6962222C226364223A2264656D6F2D7265706F227D2C2269735F696E7075745F636F6D706C657465223A747275657D7D2C7B2254657874223A2236207465737473207061737365642E227D5D2C22746F6F6C5F726573756C7473223A7B22746F6F6C755F30335A65645465726D223A7B22746F6F6C5F7573655F6964223A22746F6F6C755F30335A65645465726D222C22746F6F6C5F6E616D65223A227465726D696E616C222C2269735F6572726F72223A66616C73652C22636F6E74656E74223A7B2254657874223A227465737420726573756C743A206F6B2E2036207061737365643B2030206661696C6564227D2C226F7574707574223A6E756C6C7D7D2C22726561736F6E696E675F64657461696C73223A6E756C6C7D7D5D2C22757064617465645F6174223A22323032362D31312D30345431353A30333A33305A222C2264657461696C65645F73756D6D617279223A6E756C6C2C22696E697469616C5F70726F6A6563745F736E617073686F74223A7B22776F726B747265655F736E617073686F7473223A5B7B22776F726B747265655F70617468223A222F776F726B2F64656D6F2D7265706F222C226769745F7374617465223A7B2272656D6F74655F75726C223A6E756C6C2C22686561645F736861223A2233663961316332222C2263757272656E745F6272616E6368223A226D61696E222C2264696666223A6E756C6C7D7D5D2C22756E73617665645F6275666665725F7061746873223A5B5D2C2274696D657374616D70223A22323032362D31312D30345431353A30333A33305A227D2C2263756D756C61746976655F746F6B656E5F7573616765223A7B22696E7075745F746F6B656E73223A313830302C226F75747075745F746F6B656E73223A32322C2263616368655F6372656174696F6E5F696E7075745F746F6B656E73223A302C2263616368655F726561645F696E7075745F746F6B656E73223A307D2C22726571756573745F746F6B656E5F7573616765223A7B7D2C226D6F64656C223A7B2270726F7669646572223A22616E7468726F706963222C226D6F64656C223A22636C617564652D736F6E6E65742D342D35227D2C22636F6D706C6574696F6E5F6D6F6465223A226E6F726D616C222C2270726F66696C65223A227772697465222C2276657273696F6E223A22302E332E30227D'
);
