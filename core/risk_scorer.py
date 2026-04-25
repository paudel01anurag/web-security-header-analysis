import pandas as pd
import os
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.backends.backend_pdf import PdfPages
import numpy as np

# --- 1. CONFIGURATION ---
# Get the path to the pilot directory (parent of core)
PILOT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'pilot')

INPUT_FILE = os.path.join(PILOT_DIR, 'pilot_results.csv')
OUTPUT_CSV = os.path.join(PILOT_DIR, 'pilot_scored_results.csv')
OUTPUT_REPORT = os.path.join(PILOT_DIR, 'pilot_scoring_report.txt')
OUTPUT_PDF = os.path.join(PILOT_DIR, 'pilot_scoring_report.pdf')
VIZ_FOLDER = os.path.join(PILOT_DIR, 'visualizations')

# Define Weights and Severity based on the Multi-Vector Risk Model
SEVERITY_WEIGHTS = {
    'Critical': {
        'Content-Security-Policy': 2.0,
        'Strict-Transport-Security': 2.0,
    },
    'High': {
        'X-Frame-Options': 1.5,
        'X-Content-Type-Options': 1.5,
        'Permissions-Policy': 1.5,
    },
    'Medium': {
        'Referrer-Policy': 1.0,
        'Cache-Control': 1.0,
        'Cross-Origin-Resource-Policy': 1.0,
        'Cross-Origin-Embedder-Policy': 1.0,
        'Cross-Origin-Opener-Policy': 1.0,
    }
}

# Flatten for easier lookup
WEIGHTS = {}
HEADER_SEVERITY = {}
for severity, headers in SEVERITY_WEIGHTS.items():
    for header, weight in headers.items():
        WEIGHTS[header] = weight
        HEADER_SEVERITY[header] = severity

MAX_POSSIBLE_SCORE = sum(WEIGHTS.values())  # 14.5

# --- 2. DATA LOADING & SCORING ---
def load_and_score_data():
    """Load CSV, filter live sites, and calculate security scores."""
    if not os.path.exists(INPUT_FILE):
        print(f"❌ Error: {INPUT_FILE} not found!")
        return None, None
    
    df = pd.read_csv(INPUT_FILE)
    live_sites = df[df['status'] != 'Offline'].copy()
    
    def calculate_weighted_score(row):
        return sum(WEIGHTS[h] for h in WEIGHTS if row[h] == 'Present')
    
    live_sites['weighted_score'] = live_sites.apply(calculate_weighted_score, axis=1)
    live_sites['security_gpa'] = (live_sites['weighted_score'] / MAX_POSSIBLE_SCORE) * 100
    
    # Assign tiers
    def assign_tier(gpa):
        if gpa >= 80:
            return 'Elite'
        elif gpa >= 50:
            return 'Proactive'
        elif gpa > 0:
            return 'Basic'
        else:
            return 'High Risk'
    
    live_sites['tier'] = live_sites['security_gpa'].apply(assign_tier)
    
    # Save scored results
    live_sites.to_csv(OUTPUT_CSV, index=False)
    
    return df, live_sites

# --- 3. STATISTICAL ANALYSIS ---
def calculate_statistics(live_sites):
    """Generate comprehensive statistics for the report."""
    stats = {
        'mean': live_sites['security_gpa'].mean(),
        'median': live_sites['security_gpa'].median(),
        'std': live_sites['security_gpa'].std(),
        'min': live_sites['security_gpa'].min(),
        'max': live_sites['security_gpa'].max(),
        'q25': live_sites['security_gpa'].quantile(0.25),
        'q75': live_sites['security_gpa'].quantile(0.75),
    }
    
    # Tier counts
    tier_counts = live_sites['tier'].value_counts().to_dict()
    stats['tiers'] = {
        'Elite (80-100%)': tier_counts.get('Elite', 0),
        'Proactive (50-79%)': tier_counts.get('Proactive', 0),
        'Basic (1-49%)': tier_counts.get('Basic', 0),
        'High Risk (0%)': tier_counts.get('High Risk', 0),
    }
    
    # Header adoption rates
    header_adoption = {}
    for header in WEIGHTS.keys():
        present_count = len(live_sites[live_sites[header] == 'Present'])
        header_adoption[header] = (present_count / len(live_sites)) * 100
    
    stats['header_adoption'] = header_adoption
    
    # Missing header impact (which headers are most commonly missing in low-tier sites)
    stats['missing_impact'] = {}
    for severity in ['Critical', 'High', 'Medium']:
        headers = list(SEVERITY_WEIGHTS[severity].keys())
        low_tier = live_sites[live_sites['security_gpa'] < 50]
        missing_counts = {}
        for header in headers:
            missing_count = len(low_tier[low_tier[header] != 'Present'])
            missing_counts[header] = missing_count
        stats['missing_impact'][severity] = missing_counts
    
    return stats

# --- 4. TEXT REPORT GENERATION ---
def generate_text_report(df, live_sites, stats):
    """Generate comprehensive text report."""
    with open(OUTPUT_REPORT, 'w') as f:
        f.write("=" * 70 + "\n")
        f.write("      PILOT STUDY: SECURITY HEADER ANALYSIS REPORT\n")
        f.write("      Tranco List Analysis (500k-600k Range)\n")
        f.write("=" * 70 + "\n\n")
        
        # === EXECUTIVE SUMMARY ===
        f.write("EXECUTIVE SUMMARY\n")
        f.write("-" * 70 + "\n")
        f.write(f"Total Domains Scanned:     {len(df)}\n")
        f.write(f"Responsive Sites:          {len(live_sites)}\n")
        f.write(f"Offline/Unreachable:       {len(df) - len(live_sites)}\n")
        f.write(f"Average Security GPA:      {stats['mean']:.2f}%\n")
        f.write(f"Median Security GPA:       {stats['median']:.2f}%\n\n")
        
        # === METHODOLOGY ===
        f.write("METHODOLOGY\n")
        f.write("-" * 70 + "\n")
        f.write("This analysis employs a Multi-Vector Risk Model that assigns weights\n")
        f.write("to security headers based on their criticality in preventing web-based\n")
        f.write("attacks. Headers are categorized by severity:\n\n")
        
        for severity in ['Critical', 'High', 'Medium']:
            f.write(f"  {severity.upper()} (Weight: {list(SEVERITY_WEIGHTS[severity].values())[0]}):\n")
            for header in SEVERITY_WEIGHTS[severity].keys():
                f.write(f"    • {header}\n")
            f.write("\n")
        
        f.write(f"Maximum Possible Score: {MAX_POSSIBLE_SCORE}\n")
        f.write(f"Security GPA = (Weighted Score / {MAX_POSSIBLE_SCORE}) × 100\n\n")
        
        # === STATISTICAL SUMMARY ===
        f.write("STATISTICAL SUMMARY\n")
        f.write("-" * 70 + "\n")
        f.write(f"Mean GPA:               {stats['mean']:.2f}%\n")
        f.write(f"Median GPA:             {stats['median']:.2f}%\n")
        f.write(f"Standard Deviation:     {stats['std']:.2f}%\n")
        f.write(f"Minimum GPA:            {stats['min']:.2f}%\n")
        f.write(f"Maximum GPA:            {stats['max']:.2f}%\n")
        f.write(f"25th Percentile (Q1):   {stats['q25']:.2f}%\n")
        f.write(f"75th Percentile (Q3):   {stats['q75']:.2f}%\n\n")
        
        # === TIER DISTRIBUTION ===
        f.write("SECURITY TIER DISTRIBUTION\n")
        f.write("-" * 70 + "\n")
        for tier_name, count in stats['tiers'].items():
            percentage = (count / len(live_sites)) * 100
            f.write(f"{tier_name.ljust(25)}: {count:4d} sites ({percentage:5.2f}%)\n")
        f.write("\n")
        
        # === HEADER ADOPTION RATES ===
        f.write("HEADER ADOPTION RATES (Across All Live Sites)\n")
        f.write("-" * 70 + "\n")
        
        # Sort by severity then adoption rate
        sorted_headers = []
        for severity in ['Critical', 'High', 'Medium']:
            headers = [(h, stats['header_adoption'][h]) for h in SEVERITY_WEIGHTS[severity].keys()]
            sorted_headers.extend([(h, rate, severity) for h, rate in sorted(headers, key=lambda x: x[1], reverse=True)])
        
        for header, rate, severity in sorted_headers:
            f.write(f"{header.ljust(35)} [{severity.ljust(8)}]: {rate:5.1f}%\n")
        f.write("\n")
        
        # === MISSING HEADER IMPACT ===
        f.write("MISSING HEADER IMPACT ANALYSIS\n")
        f.write("(Among sites with GPA < 50%)\n")
        f.write("-" * 70 + "\n")
        low_tier_count = len(live_sites[live_sites['security_gpa'] < 50])
        f.write(f"Total Low-Performing Sites: {low_tier_count}\n\n")
        
        for severity in ['Critical', 'High', 'Medium']:
            f.write(f"  {severity.upper()} Headers:\n")
            for header, count in stats['missing_impact'][severity].items():
                percentage = (count / low_tier_count) * 100 if low_tier_count > 0 else 0
                f.write(f"    {header.ljust(35)}: {count:4d} sites ({percentage:5.1f}%)\n")
            f.write("\n")
        
        # === TOP PERFORMERS ===
        f.write("TOP 10 PERFORMING DOMAINS\n")
        f.write("-" * 70 + "\n")
        top_10 = live_sites.nlargest(10, 'security_gpa')[['domain', 'security_gpa', 'weighted_score']]
        for idx, row in top_10.iterrows():
            f.write(f"{row['domain'].ljust(40)} : {row['security_gpa']:5.1f}% ({row['weighted_score']:.1f}/{MAX_POSSIBLE_SCORE})\n")
        f.write("\n")
        
        # === BOTTOM PERFORMERS ===
        f.write("BOTTOM 10 PERFORMING DOMAINS\n")
        f.write("-" * 70 + "\n")
        bottom_10 = live_sites.nsmallest(10, 'security_gpa')[['domain', 'security_gpa', 'weighted_score']]
        for idx, row in bottom_10.iterrows():
            f.write(f"{row['domain'].ljust(40)} : {row['security_gpa']:5.1f}% ({row['weighted_score']:.1f}/{MAX_POSSIBLE_SCORE})\n")
        f.write("\n")
        
        f.write("=" * 70 + "\n")
        f.write("END OF REPORT\n")
        f.write("=" * 70 + "\n")

# --- 5. VISUALIZATION GENERATION ---
def create_visualizations(live_sites, stats):
    """Generate all 6 visualization charts as PNG files."""
    
    # Create visualizations folder
    if not os.path.exists(VIZ_FOLDER):
        os.makedirs(VIZ_FOLDER)
    
    # Set style
    plt.style.use('seaborn-v0_8-darkgrid')
    colors = {
        'Critical': '#d32f2f',
        'High': '#f57c00',
        'Medium': '#fbc02d',
        'Elite': '#388e3c',
        'Proactive': '#1976d2',
        'Basic': '#f57c00',
        'High Risk': '#d32f2f'
    }
    
    # === CHART 1: Tier Distribution (Bar Chart) ===
    fig, ax = plt.subplots(figsize=(10, 6))
    tier_order = ['Elite', 'Proactive', 'Basic', 'High Risk']
    tier_labels = ['Elite\n(80-100%)', 'Proactive\n(50-79%)', 'Basic\n(1-49%)', 'High Risk\n(0%)']
    tier_counts_ordered = [stats['tiers'][f'{tier} (80-100%)' if tier == 'Elite' else 
                                          f'{tier} (50-79%)' if tier == 'Proactive' else
                                          f'{tier} (1-49%)' if tier == 'Basic' else
                                          f'{tier} (0%)'] for tier in tier_order]
    
    bars = ax.bar(tier_labels, tier_counts_ordered, color=[colors[t] for t in tier_order], edgecolor='black', linewidth=1.2)
    
    # Add value labels on bars
    for bar in bars:
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height,
                f'{int(height)}',
                ha='center', va='bottom', fontsize=11, fontweight='bold')
    
    ax.set_title('Security Tier Distribution', fontsize=16, fontweight='bold', pad=20)
    ax.set_xlabel('Security Tier', fontsize=12, fontweight='bold')
    ax.set_ylabel('Number of Sites', fontsize=12, fontweight='bold')
    ax.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(f'{VIZ_FOLDER}/1_tier_distribution.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # === CHART 2: Header Adoption Rates (Horizontal Bar Chart) ===
    fig, ax = plt.subplots(figsize=(12, 8))
    
    # Prepare data sorted by adoption rate
    headers_data = [(h, stats['header_adoption'][h], HEADER_SEVERITY[h]) for h in WEIGHTS.keys()]
    headers_data.sort(key=lambda x: x[1])
    
    headers = [h[0] for h in headers_data]
    rates = [h[1] for h in headers_data]
    severities = [h[2] for h in headers_data]
    
    bar_colors = [colors[s] for s in severities]
    
    bars = ax.barh(headers, rates, color=bar_colors, edgecolor='black', linewidth=1)
    
    # Add percentage labels
    for i, (bar, rate) in enumerate(zip(bars, rates)):
        ax.text(rate + 1, i, f'{rate:.1f}%', va='center', fontsize=9)
    
    ax.set_title('Security Header Adoption Rates', fontsize=16, fontweight='bold', pad=20)
    ax.set_xlabel('Adoption Rate (%)', fontsize=12, fontweight='bold')
    ax.set_ylabel('Security Header', fontsize=12, fontweight='bold')
    ax.set_xlim(0, 105)
    
    # Legend
    legend_elements = [mpatches.Patch(color=colors['Critical'], label='Critical'),
                      mpatches.Patch(color=colors['High'], label='High'),
                      mpatches.Patch(color=colors['Medium'], label='Medium')]
    ax.legend(handles=legend_elements, loc='lower right', fontsize=10)
    
    plt.tight_layout()
    plt.savefig(f'{VIZ_FOLDER}/2_header_adoption.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # === CHART 3: Score Distribution (Histogram) ===
    fig, ax = plt.subplots(figsize=(10, 6))
    
    n, bins, patches = ax.hist(live_sites['security_gpa'], bins=20, edgecolor='black', linewidth=1.2)
    
    # Color bins by tier
    for i, patch in enumerate(patches):
        bin_center = (bins[i] + bins[i+1]) / 2
        if bin_center >= 80:
            patch.set_facecolor(colors['Elite'])
        elif bin_center >= 50:
            patch.set_facecolor(colors['Proactive'])
        elif bin_center > 0:
            patch.set_facecolor(colors['Basic'])
        else:
            patch.set_facecolor(colors['High Risk'])
    
    ax.axvline(stats['mean'], color='red', linestyle='--', linewidth=2, label=f'Mean: {stats["mean"]:.1f}%')
    ax.axvline(stats['median'], color='blue', linestyle='--', linewidth=2, label=f'Median: {stats["median"]:.1f}%')
    
    ax.set_title('Distribution of Security GPA Scores', fontsize=16, fontweight='bold', pad=20)
    ax.set_xlabel('Security GPA (%)', fontsize=12, fontweight='bold')
    ax.set_ylabel('Number of Sites', fontsize=12, fontweight='bold')
    ax.legend(fontsize=10)
    ax.grid(axis='y', alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f'{VIZ_FOLDER}/3_score_histogram.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # === CHART 4: Top/Bottom Performers ===
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
    
    # Top 10
    top_10 = live_sites.nlargest(10, 'security_gpa')
    ax1.barh(range(10), top_10['security_gpa'].values, color=colors['Elite'], edgecolor='black', linewidth=1.2)
    ax1.set_yticks(range(10))
    ax1.set_yticklabels([f"{i+1}. {domain[:30]}" for i, domain in enumerate(top_10['domain'].values)], fontsize=9)
    ax1.set_xlabel('Security GPA (%)', fontsize=11, fontweight='bold')
    ax1.set_title('Top 10 Performers', fontsize=14, fontweight='bold')
    ax1.invert_yaxis()
    ax1.set_xlim(0, 100)
    ax1.grid(axis='x', alpha=0.3)
    
    # Add score labels
    for i, score in enumerate(top_10['security_gpa'].values):
        ax1.text(score + 1, i, f'{score:.1f}%', va='center', fontsize=9)
    
    # Bottom 10
    bottom_10 = live_sites.nsmallest(10, 'security_gpa')
    ax2.barh(range(10), bottom_10['security_gpa'].values, color=colors['High Risk'], edgecolor='black', linewidth=1.2)
    ax2.set_yticks(range(10))
    ax2.set_yticklabels([f"{i+1}. {domain[:30]}" for i, domain in enumerate(bottom_10['domain'].values)], fontsize=9)
    ax2.set_xlabel('Security GPA (%)', fontsize=11, fontweight='bold')
    ax2.set_title('Bottom 10 Performers', fontsize=14, fontweight='bold')
    ax2.invert_yaxis()
    ax2.set_xlim(0, 100)
    ax2.grid(axis='x', alpha=0.3)
    
    # Add score labels
    for i, score in enumerate(bottom_10['security_gpa'].values):
        ax2.text(score + 1, i, f'{score:.1f}%', va='center', fontsize=9)
    
    plt.tight_layout()
    plt.savefig(f'{VIZ_FOLDER}/4_top_bottom_performers.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # === CHART 5: Missing Headers Impact ===
    fig, ax = plt.subplots(figsize=(12, 6))
    
    severities_list = ['Critical', 'High', 'Medium']
    x = np.arange(len(severities_list))
    width = 0.15
    
    # Get all unique headers across severities
    all_headers_by_severity = {s: list(stats['missing_impact'][s].keys()) for s in severities_list}
    max_headers = max(len(h) for h in all_headers_by_severity.values())
    
    # Plot grouped bars
    for i in range(max_headers):
        offsets = []
        values = []
        labels = []
        for severity in severities_list:
            headers = all_headers_by_severity[severity]
            if i < len(headers):
                header = headers[i]
                count = stats['missing_impact'][severity][header]
                offsets.append(x[severities_list.index(severity)])
                values.append(count)
                labels.append(header.split('-')[-1][:10])  # Shortened label
        
        if values:
            ax.bar([o + i*width for o in offsets], values, width, 
                   label=labels[0] if len(set(labels)) == 1 else f'Header {i+1}',
                   edgecolor='black', linewidth=0.8)
    
    ax.set_xlabel('Severity Category', fontsize=12, fontweight='bold')
    ax.set_ylabel('Number of Low-Tier Sites Missing Header', fontsize=12, fontweight='bold')
    ax.set_title('Missing Headers Impact Analysis (Sites with GPA < 50%)', fontsize=14, fontweight='bold', pad=20)
    ax.set_xticks(x + width * (max_headers-1) / 2)
    ax.set_xticklabels(severities_list)
    ax.legend(fontsize=8, loc='upper right', ncol=2)
    ax.grid(axis='y', alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(f'{VIZ_FOLDER}/5_missing_headers_impact.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    # === CHART 6: Severity Adoption Pie Charts ===
    fig, axes = plt.subplots(1, 3, figsize=(16, 5))
    
    for idx, severity in enumerate(['Critical', 'High', 'Medium']):
        headers = list(SEVERITY_WEIGHTS[severity].keys())
        adoption_rates = [stats['header_adoption'][h] for h in headers]
        
        # Create pie chart
        wedges, texts, autotexts = axes[idx].pie(adoption_rates, labels=headers, autopct='%1.1f%%',
                                                   startangle=90, colors=plt.cm.Oranges(np.linspace(0.3, 0.7, len(headers))),
                                                   textprops={'fontsize': 9})
        
        # Bold the percentages
        for autotext in autotexts:
            autotext.set_color('white')
            autotext.set_fontweight('bold')
        
        axes[idx].set_title(f'{severity} Headers\nAdoption', fontsize=12, fontweight='bold')
    
    plt.suptitle('Header Adoption by Severity Category', fontsize=16, fontweight='bold', y=1.02)
    plt.tight_layout()
    plt.savefig(f'{VIZ_FOLDER}/6_severity_pies.png', dpi=300, bbox_inches='tight')
    plt.close()
    
    print(f"✅ All visualizations saved to '{VIZ_FOLDER}/' folder")

# --- 6. PDF REPORT GENERATION ---
def generate_pdf_report(stats, live_sites):
    """Combine text summary and visualizations into a professional PDF."""
    
    with PdfPages(OUTPUT_PDF) as pdf:
        # Page 1: Title Page
        fig = plt.figure(figsize=(8.5, 11))
        fig.text(0.5, 0.7, 'PILOT STUDY', ha='center', fontsize=28, fontweight='bold')
        fig.text(0.5, 0.65, 'Security Header Analysis Report', ha='center', fontsize=20)
        fig.text(0.5, 0.6, 'Tranco List Analysis (500k-600k Range)', ha='center', fontsize=14, style='italic')
        fig.text(0.5, 0.4, f'Total Sites Analyzed: {len(live_sites)}', ha='center', fontsize=12)
        fig.text(0.5, 0.35, f'Average Security GPA: {stats["mean"]:.2f}%', ha='center', fontsize=12)
        fig.text(0.5, 0.15, 'Generated using Multi-Vector Risk Assessment Model', ha='center', fontsize=10, style='italic')
        plt.axis('off')
        pdf.savefig(fig, bbox_inches='tight')
        plt.close()
        
        # Page 2: Statistical Summary
        fig = plt.figure(figsize=(8.5, 11))
        fig.text(0.5, 0.95, 'Statistical Summary', ha='center', fontsize=18, fontweight='bold')
        
        summary_text = f"""
        DESCRIPTIVE STATISTICS:
        ──────────────────────────────────────────────────
        Mean GPA:                    {stats['mean']:.2f}%
        Median GPA:                  {stats['median']:.2f}%
        Standard Deviation:          {stats['std']:.2f}%
        Minimum GPA:                 {stats['min']:.2f}%
        Maximum GPA:                 {stats['max']:.2f}%
        25th Percentile (Q1):        {stats['q25']:.2f}%
        75th Percentile (Q3):        {stats['q75']:.2f}%
        
        
        TIER DISTRIBUTION:
        ──────────────────────────────────────────────────
        Elite (80-100%):             {stats['tiers']['Elite (80-100%)']} sites
        Proactive (50-79%):          {stats['tiers']['Proactive (50-79%)']} sites
        Basic (1-49%):               {stats['tiers']['Basic (1-49%)']} sites
        High Risk (0%):              {stats['tiers']['High Risk (0%)']} sites
        """
        
        fig.text(0.1, 0.75, summary_text, ha='left', fontsize=11, family='monospace', va='top')
        plt.axis('off')
        pdf.savefig(fig, bbox_inches='tight')
        plt.close()
        
        # Add all visualization images
        viz_files = [
            '1_tier_distribution.png',
            '2_header_adoption.png',
            '3_score_histogram.png',
            '4_top_bottom_performers.png',
            '5_missing_headers_impact.png',
            '6_severity_pies.png'
        ]
        
        for viz_file in viz_files:
            img_path = os.path.join(VIZ_FOLDER, viz_file)
            if os.path.exists(img_path):
                img = plt.imread(img_path)
                fig, ax = plt.subplots(figsize=(8.5, 11))
                ax.imshow(img)
                ax.axis('off')
                pdf.savefig(fig, bbox_inches='tight')
                plt.close()
    
    print(f"✅ PDF report saved as '{OUTPUT_PDF}'")

# --- MAIN EXECUTION ---
def run_complete_analysis():
    """Main function to run the complete analysis pipeline."""
    
    print("\n" + "="*70)
    print("  STARTING PILOT STUDY ANALYSIS")
    print("="*70 + "\n")
    
    # Step 1: Load and score data
    print("📊 Step 1/5: Loading and scoring data...")
    df, live_sites = load_and_score_data()
    if df is None:
        return
    print(f"   ✓ Loaded {len(df)} domains, {len(live_sites)} responsive")
    
    # Step 2: Calculate statistics
    print("\n📈 Step 2/5: Calculating statistics...")
    stats = calculate_statistics(live_sites)
    print(f"   ✓ Generated comprehensive statistics")
    
    # Step 3: Generate text report
    print("\n📝 Step 3/5: Generating text report...")
    generate_text_report(df, live_sites, stats)
    print(f"   ✓ Report saved as '{OUTPUT_REPORT}'")
    
    # Step 4: Create visualizations
    print("\n📊 Step 4/5: Creating visualizations...")
    create_visualizations(live_sites, stats)
    
    # Step 5: Generate PDF
    print("\n📄 Step 5/5: Generating PDF report...")
    generate_pdf_report(stats, live_sites)
    
    print("\n" + "="*70)
    print("  ✨ ANALYSIS COMPLETE!")
    print("="*70)
    print(f"\n📁 Output Files:")
    print(f"   • {OUTPUT_CSV}")
    print(f"   • {OUTPUT_REPORT}")
    print(f"   • {OUTPUT_PDF}")
    print(f"   • {VIZ_FOLDER}/ (6 PNG charts)")
    print("\n")

if __name__ == "__main__":
    run_complete_analysis()
