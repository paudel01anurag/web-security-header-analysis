import pandas as pd
import matplotlib.pyplot as plt
import os

def create_visualization():
    # 1. Load the pilot results you just shared
    file_path = "pilot_results.csv"
    if not os.path.exists(file_path):
        print(f"Error: {file_path} not found! Make sure you are in the right folder.")
        return
    
    df = pd.read_csv(file_path)

    # 2. Filter for sites that were NOT Offline
    # We only analyze headers for sites that actually responded (200, 403, 404, etc.)
    live_sites = df[df['status'] != 'Offline']
    total_live = len(live_sites)
    
    print(f"--- Analyzing {total_live} Responsive Sites ---")

    # 3. Your 10 Research Headers
    headers = [
        'Content-Security-Policy', 'Strict-Transport-Security', 
        'X-Frame-Options', 'X-Content-Type-Options', 
        'Referrer-Policy', 'Permissions-Policy', 
        'Cross-Origin-Resource-Policy', 'Cross-Origin-Embedder-Policy', 
        'Cross-Origin-Opener-Policy', 'Cache-Control'
    ]
    
    # 4. Calculate adoption rates (Percentage of "Present")
    stats = {}
    for h in headers:
        present_count = (live_sites[h] == "Present").sum()
        percentage = (present_count / total_live) * 100
        stats[h] = percentage

    # 5. Create a professional horizontal Bar Chart
    # Sorting ensures the chart looks organized (Weakest to Strongest)
    s = pd.Series(stats).sort_values(ascending=True)
    
    plt.figure(figsize=(12, 8))
    s.plot(kind='barh', color='skyblue', edgecolor='black')
    
    plt.title(f"Security Header Adoption Rates (N={total_live} Mid-Tier Sites)", fontsize=16)
    plt.xlabel("Percentage of Sites with Header (%)", fontsize=14)
    plt.xlim(0, 110) # Added buffer for the percentage labels
    plt.grid(axis='x', linestyle='--', alpha=0.7)
    
    # Add the percentage values on top of each bar
    for i, v in enumerate(s):
        plt.text(v + 1, i, f"{v:.1f}%", va='center', fontweight='bold', fontsize=12)

    plt.tight_layout()
    
    # 6. Save the chart for your report
    output_img = "pilot_visualization.png"
    plt.savefig(output_img)
    print(f"\n[★] SUCCESS: Bird's Eye Chart saved as: {output_img}")

if __name__ == "__main__":
    create_visualization()